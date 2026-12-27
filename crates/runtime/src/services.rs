//! Managed background services with an explicit boot/status/shutdown
//! lifecycle, owned by an application (not by request handlers).

use std::sync::Arc;

use orion_contracts::{BoxFuture, CallContext, CancellationToken, DomainError, ErrorKind};

/// A background unit with a managed lifecycle.
///
/// `boot` runs once when the owning application boots, `status` reports a
/// short human-readable status string on demand, and `shutdown` runs once
/// at shutdown in reverse registration order.
pub trait ManagedComponent: Send + Sync {
    /// Stable service name used for diagnostics and snapshots.
    fn name(&self) -> &str;

    /// Boots the service.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when startup fails; already-started
    /// companions are shut down by the registry.
    fn activate<'a>(&'a self, ctx: &'a CallContext) -> BoxFuture<'a, Result<(), DomainError>>;

    /// Reports the current service status as a short string.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the state cannot be determined.
    fn liveness<'a>(&'a self, ctx: &'a CallContext) -> BoxFuture<'a, Result<String, DomainError>>;

    /// Terminates the service, releasing its resources.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when shutdown fails.
    fn deactivate<'a>(&'a self, ctx: &'a CallContext) -> BoxFuture<'a, Result<(), DomainError>>;
}

/// Ordered registry of [`ManagedComponent`] units.
///
/// # Examples
///
/// ```
/// use std::sync::Arc;
///
/// use orion_contracts::{BoxFuture, CallContext, DomainError};
/// use orion_runtime::{ManagedComponent, ComponentRegistry};
///
/// #[derive(Debug)]
/// struct Ping;
///
/// impl ManagedComponent for Ping {
///     fn name(&self) -> &str {
///         "ping"
///     }
///     fn activate<'a>(&'a self, _ctx: &'a CallContext) -> BoxFuture<'a, Result<(), DomainError>> {
///         Box::pin(async move { Ok(()) })
///     }
///     fn liveness<'a>(&'a self, _ctx: &'a CallContext) -> BoxFuture<'a, Result<String, DomainError>> {
///         Box::pin(async move { Ok(String::from("ready")) })
///     }
///     fn deactivate<'a>(&'a self, _ctx: &'a CallContext) -> BoxFuture<'a, Result<(), DomainError>> {
///         Box::pin(async move { Ok(()) })
///     }
/// }
///
/// let registry = ComponentRegistry::new().with_service(Arc::new(Ping));
/// assert_eq!(registry.len(), 1);
/// ```
/// Lifecycle state of one registered component.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[expect(clippy::exhaustive_enums, reason = "closed component lifecycle set")]
pub enum ComponentState {
    /// Registered, never booted (or boot was cancelled before it ran).
    #[default]
    Registered,
    /// Boot in progress.
    Starting,
    /// Booted and running.
    Started,
    /// Shutdown in progress.
    Stopping,
    /// Shut down (or rolled back after a failed boot).
    Stopped,
    /// Boot or shutdown failed.
    Failed,
}

/// One registered component and its lifecycle state.
struct ComponentEntry {
    service: Arc<dyn ManagedComponent>,
    state: std::sync::Mutex<ComponentState>,
}

impl ComponentEntry {
    fn new(service: Arc<dyn ManagedComponent>) -> Self {
        Self { service, state: std::sync::Mutex::new(ComponentState::Registered) }
    }

    fn state(&self) -> ComponentState {
        *self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn set_state(&self, next: ComponentState) {
        *self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = next;
    }
}

/// Registry of managed components, each carrying its own lifecycle state.
#[derive(Default)]
pub struct ComponentRegistry {
    entries: Vec<ComponentEntry>,
    started: std::sync::atomic::AtomicBool,
}

impl core::fmt::Debug for ComponentRegistry {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.debug_struct("ComponentRegistry").field("names", &self.names()).finish_non_exhaustive()
    }
}

impl ComponentRegistry {
    /// Creates a component registry with no entries.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a registry from pre-collected services, in registration order.
    #[must_use]
    pub fn from_services(services: Vec<Arc<dyn ManagedComponent>>) -> Self {
        let mut registry = Self { entries: Vec::new(), started: std::sync::atomic::AtomicBool::new(false) };
        for service in services {
            registry.register(service);
        }
        registry
    }

    /// Appends `service` in place without panicking on duplicate names.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`Conflict`) when a service with the same name
    /// is already registered.
    pub fn try_register(&mut self, service: Arc<dyn ManagedComponent>) -> Result<(), DomainError> {
        if self.entries.iter().any(|existing| existing.service.name() == service.name()) {
            return Err(DomainError::new(
                ErrorKind::Conflict,
                "SVC_DUPLICATE",
                "managed service name already registered",
            ));
        }
        self.entries.push(ComponentEntry::new(service));
        Ok(())
    }

    /// Appends `service` (builder style).
    ///
    /// # Panics
    ///
    /// Panics when a service with the same name is already registered.
    #[must_use]
    pub fn with_service(mut self, service: Arc<dyn ManagedComponent>) -> Self {
        self.register(service);
        self
    }

    /// Appends `service` in place.
    ///
    /// # Panics
    ///
    /// Panics when a service with the same name is already registered.
    pub fn register(&mut self, service: Arc<dyn ManagedComponent>) {
        let name = String::from(service.name());
        assert!(
            self.try_register(service).is_ok(),
            "duplicate managed service name: {name}"
        );
    }

    /// Returns the registered services in registration order.
    #[must_use]
    pub fn services(&self) -> Vec<Arc<dyn ManagedComponent>> {
        self.entries.iter().map(|entry| Arc::clone(&entry.service)).collect()
    }

    /// Returns the lifecycle state of the service registered under
    /// `name`, when present.
    #[must_use]
    pub fn state_of(&self, name: &str) -> Option<ComponentState> {
        self.entries.iter().find(|entry| entry.service.name() == name).map(ComponentEntry::state)
    }

    /// Returns `true` between a successful boot and the matching shutdown.
    /// Implementations must not panic: a panicking boot abandons the
    /// lifecycle mid-flight (callers that need isolation should spawn).
    #[must_use]
    pub fn is_started(&self) -> bool {
        self.started.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Returns the number of registered services.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no services are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the registered service names in registration order.
    #[must_use]
    pub fn names(&self) -> Vec<String> {
        self.entries.iter().map(|entry| String::from(entry.service.name())).collect()
    }

    /// Returns the service registered under `name`, when present.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<Arc<dyn ManagedComponent>> {
        self.entries.iter().find(|entry| entry.service.name() == name).map(|entry| Arc::clone(&entry.service))
    }

    /// Boots every service sequentially in registration order. Booting an
    /// already-started registry is a no-op. Concurrent lifecycle calls must
    /// be serialized by the caller.
    ///
    /// On the first failure, every service attempted so far (including the
    /// failing one) is shut down in reverse order with a fresh context
    /// (best effort), and the original error is returned.
    ///
    /// # Errors
    ///
    /// Returns the first boot [`DomainError`] encountered, or a
    /// cancellation error when `ctx` is cancelled between boots.
    pub async fn activate_all(&self, ctx: &CallContext) -> Result<(), DomainError> {
        if self.started.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return Ok(());
        }
        let rollback_ctx = ctx.clone().with_cancellation(CancellationToken::new());
        for (index, entry) in self.entries.iter().enumerate() {
            let (failure, attempted) = if ctx.cancellation().is_cancelled() {
                (Some(DomainError::new(ErrorKind::Cancelled, "SVC_CANCELLED", "service boot cancelled")), false)
            } else {
                entry.set_state(ComponentState::Starting);
                (entry.service.activate(ctx).await.err(), true)
            };
            if let Some(error) = failure {
                if attempted {
                    entry.set_state(ComponentState::Failed);
                }
                let rollback_end = if attempted { index + 1 } else { index };
                for previous in self.entries[..rollback_end].iter().rev() {
                    previous.set_state(ComponentState::Stopping);
                    let _ignored = previous.service.deactivate(&rollback_ctx).await;
                    if previous.state() == ComponentState::Stopping {
                        previous.set_state(ComponentState::Stopped);
                    }
                }
                self.started.store(false, std::sync::atomic::Ordering::SeqCst);
                return Err(error);
            }
            entry.set_state(ComponentState::Started);
        }
        Ok(())
    }

    /// Shuts down every started service in reverse registration order.
    /// Shutting down a non-started registry is a no-op. All services are
    /// attempted even when some fail.
    ///
    /// # Errors
    ///
    /// Returns one rolled-up [`DomainError`] naming every failing service
    /// code when any shutdown fails.
    pub async fn deactivate_all(&self, ctx: &CallContext) -> Result<(), DomainError> {
        if !self.started.swap(false, std::sync::atomic::Ordering::SeqCst) {
            return Ok(());
        }
        let mut failed_codes: Vec<String> = Vec::new();
        for entry in self.entries.iter().rev() {
            if entry.state() != ComponentState::Started {
                continue;
            }
            entry.set_state(ComponentState::Stopping);
            match entry.service.deactivate(ctx).await {
                Ok(()) => entry.set_state(ComponentState::Stopped),
                Err(error) => {
                    entry.set_state(ComponentState::Failed);
                    failed_codes.push(format!("{}:{}", entry.service.name(), error.code()));
                }
            }
        }
        if failed_codes.is_empty() {
            Ok(())
        } else {
            Err(DomainError::with_owned_message(
                ErrorKind::Internal,
                "SVC_SHUTDOWN_FAILED",
                format!("managed service shutdown failures: {}", failed_codes.join(",")),
            ))
        }
    }

    /// Snapshots `(name, status)` pairs; a failing `status` reads as `"unavailable"`.
    #[must_use]
    pub async fn snapshot(&self, ctx: &CallContext) -> Vec<(String, String)> {
        let mut out = Vec::with_capacity(self.entries.len());
        for entry in &self.entries {
            let text = entry.service.liveness(ctx).await.unwrap_or_else(|_err| String::from("unavailable"));
            out.push((String::from(entry.service.name()), text));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::{ManagedComponent, ComponentRegistry};
    use orion_contracts::{
        BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind,
        ProjectionRole, ReadConsistency, TenantScope, Uuid,
    };
    use std::sync::{Arc, Mutex};

    #[derive(Debug)]
    struct Recorder {
        label: &'static str,
        log: Arc<Mutex<Vec<String>>>,
        fail_at: Option<&'static str>,
    }

    impl Recorder {
        fn record(&self, event: &str) -> Result<(), DomainError> {
            if let Ok(mut guard) = self.log.lock() {
                guard.push(format!("{}:{event}", self.label));
            }
            if self.fail_at == Some(event) {
                return Err(DomainError::new(ErrorKind::Internal, "SVC_FAIL", "forced failure"));
            }
            Ok(())
        }
    }

    impl ManagedComponent for Recorder {
        fn name(&self) -> &str {
            self.label
        }
        fn activate<'a>(&'a self, _ctx: &'a CallContext) -> BoxFuture<'a, Result<(), DomainError>> {
            Box::pin(async move { self.record("boot") })
        }
        fn liveness<'a>(&'a self, _ctx: &'a CallContext) -> BoxFuture<'a, Result<String, DomainError>> {
            Box::pin(async move {
                self.record("status")?;
                Ok(String::from("ready"))
            })
        }
        fn deactivate<'a>(&'a self, _ctx: &'a CallContext) -> BoxFuture<'a, Result<(), DomainError>> {
            Box::pin(async move { self.record("shutdown") })
        }
    }

    fn context() -> CallContext {
        CallContext::new(
            TenantScope::Global,
            CorrelationId::new(Uuid::from_bytes([4; 16])),
            CancellationToken::new(),
            ReadConsistency::Primary,
            ProjectionRole::Public,
        )
    }

    fn registry(log: &Arc<Mutex<Vec<String>>>, fail: Option<(&'static str, &'static str)>) -> ComponentRegistry {
        let mut out = ComponentRegistry::new();
        for label in ["a", "b", "c"] {
            out.register(Arc::new(Recorder {
                label,
                log: Arc::clone(log),
                fail_at: fail.and_then(|(name, event)| (name == label).then_some(event)),
            }));
        }
        out
    }

    #[tokio::test]
    async fn boots_in_order_and_shuts_down_in_reverse() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let registry = registry(&log, None);
        let ctx = context();
        registry.activate_all(&ctx).await.expect("boot all");
        let snapshot = registry.snapshot(&ctx).await;
        assert_eq!(snapshot, vec![
            (String::from("a"), String::from("ready")),
            (String::from("b"), String::from("ready")),
            (String::from("c"), String::from("ready")),
        ]);
        registry.deactivate_all(&ctx).await.expect("shutdown all");
        assert_eq!(
            *log.lock().expect("lock"),
            vec!["a:boot", "b:boot", "c:boot", "a:status", "b:status", "c:status", "c:shutdown", "b:shutdown", "a:shutdown"]
        );
        assert!(!registry.is_started(), "deactivate_all cleared the started flag");
        registry.activate_all(&ctx).await.expect("reboot after shutdown");
        assert!(registry.is_started());
        registry.activate_all(&ctx).await.expect("second boot is a no-op");
        registry.deactivate_all(&ctx).await.expect("second shutdown");
        assert_eq!(registry.names(), vec![String::from("a"), String::from("b"), String::from("c")]);
        assert!(registry.get("b").is_some());
        assert!(registry.get("missing").is_none());
    }

    #[tokio::test]
    async fn boot_failure_rolls_back_attempted_services() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let registry = registry(&log, Some(("b", "boot")));
        let ctx = context();
        let err = registry.activate_all(&ctx).await.expect_err("b fails");
        assert_eq!(err.code(), "SVC_FAIL");
        assert_eq!(*log.lock().expect("lock"), vec!["a:boot", "b:boot", "b:shutdown", "a:shutdown"]);
    }

    #[tokio::test]
    async fn deactivate_all_continues_past_failures_and_rolls_up_errors() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let registry = registry(&log, Some(("b", "shutdown")));
        let ctx = context();
        registry.activate_all(&ctx).await.expect("boot all");
        let err = registry.deactivate_all(&ctx).await.expect_err("b shutdown fails");
        assert_eq!(err.code(), "SVC_SHUTDOWN_FAILED");
        assert_eq!(
            *log.lock().expect("lock"),
            vec!["a:boot", "b:boot", "c:boot", "c:shutdown", "b:shutdown", "a:shutdown"]
        );
        assert!(!registry.is_started());
        registry.deactivate_all(&ctx).await.expect("second shutdown is a no-op");
    }
}
