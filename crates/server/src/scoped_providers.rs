//! Request-scoped providers resolved once per call.
//!
//! A factory registered for a concrete type runs lazily on first
//! use within a call and the produced `Arc` is cached under the
//! call's correlation id together with the identity of its
//! cancellation token. Dispatch builds a fresh token per HTTP
//! request, so concurrent requests never share a bucket even
//! under one traceparent or an identical digest. The pipeline
//! attaches a refcounted guard per invocation: the bucket is
//! evicted only when the last in-flight invocation holding that
//! key finishes (including unwind), so a finishing call can
//! never evict or rebuild a sibling still in flight.

use std::any::{Any, TypeId};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use orion_contracts::{CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind};

pub use crate::durable_scope::{DurableScopeId, MAX_DURABLE_SCOPES};

type AnyFactoryCell = Arc<dyn Fn(&CallContext) -> Arc<dyn Any + Send + Sync> + Send + Sync>;
struct ScopedEntry {
    token: CancellationToken,
    refs: u32,
    values: HashMap<TypeId, Arc<dyn Any + Send + Sync>>,
}
type ScopedInstances = HashMap<CorrelationId, Vec<ScopedEntry>>;
type DurableInstances = BTreeMap<DurableScopeId, HashMap<TypeId, Arc<dyn Any + Send + Sync>>>;

fn find_or_create_entry<'a>(
    entries: &'a mut Vec<ScopedEntry>,
    token: &CancellationToken,
) -> &'a mut ScopedEntry {
    if let Some(position) = entries.iter().position(|entry| entry.token.same_token(token)) {
        return &mut entries[position];
    }
    entries.push(ScopedEntry { token: token.clone(), refs: 0, values: HashMap::new() });
    entries.last_mut().expect("entry just pushed")
}

/// Registry of factories for request-scoped provider types.
#[derive(Default)]
pub struct ScopedProviderRegistry {
    factories: Mutex<HashMap<TypeId, AnyFactoryCell>>,
    instances: Mutex<ScopedInstances>,
    durable: Mutex<DurableInstances>, max_durable_scopes: usize,
}

impl ScopedProviderRegistry {
    /// Creates a registry retaining at most `max_durable_scopes` durable scope groups.
    #[must_use]
    pub fn new_with_capacity(max_durable_scopes: usize) -> Self {
        Self { max_durable_scopes, ..Self::default() }
    }

    /// Sets the durable scope group capacity (`0` = the 256 default).
    #[must_use]
    pub fn with_max_durable_scopes(mut self, max_durable_scopes: usize) -> Self {
        self.max_durable_scopes = max_durable_scopes;
        self
    }

    /// Creates a provider map with no registered factories.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers `factory` for provider type `T`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`Conflict`) when a factory for `T`
    /// is already registered, or (`Internal`) when a lock is poisoned.
    pub fn register<T>(
        &self,
        factory: impl Fn(&CallContext) -> Arc<T> + Send + Sync + 'static,
    ) -> Result<(), DomainError>
    where
        T: Any + Send + Sync + 'static,
    {
        let erased: AnyFactoryCell =
            Arc::new(move |ctx| {
                let created: Arc<dyn Any + Send + Sync> = factory(ctx);
                created
            });
        let mut factories = self.factories.lock().map_err(|_poisoned| {
            DomainError::new(ErrorKind::Internal, "REQUEST_SCOPE_LOCK", "request scope lock poisoned")
        })?;
        if factories.contains_key(&TypeId::of::<T>()) {
            return Err(DomainError::new(
                ErrorKind::Conflict,
                "REQUEST_SCOPE_DUPLICATE",
                "request-scoped factory already registered",
            ));
        }
        factories.insert(TypeId::of::<T>(), erased);
        Ok(())
    }

    /// Registers a pre-built singleton instance `T` resolvable within request scope.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`Conflict`) when a factory for `T`
    /// is already registered, or (`Internal`) when a lock is poisoned.
    pub fn register_shared<T>(&self, instance: Arc<T>) -> Result<(), DomainError>
    where
        T: Any + Send + Sync + 'static,
    {
        self.register::<T>(move |_ctx| Arc::clone(&instance))
    }

    /// Returns a diagnostic error naming `T` when no factory is registered.
    #[must_use]
    pub fn missing_provider_error<T: Any + 'static>() -> DomainError {
        DomainError::with_owned_message(
            ErrorKind::NotFound,
            "REQUEST_SCOPE_MISSING",
            format!("no provider registered for {}", core::any::type_name::<T>()),
        )
    }

    /// Returns the cached instance for `T` under `ctx`, creating it once.
    ///
    /// Returns `None` when no factory is registered for `T` or a
    /// lock is poisoned. The factory runs without registry locks
    /// held, so it may itself resolve other scoped types.
    #[must_use]
    pub fn get<T>(&self, ctx: &CallContext) -> Option<Arc<T>>
    where
        T: Any + Send + Sync + 'static,
    {
        if let Some(cached) = self.cached::<T>(ctx) {
            return Some(cached);
        }
        let factory = {
            let factories = self.factories.lock().ok()?;
            Arc::clone(factories.get(&TypeId::of::<T>())?)
        };
        let created = factory(ctx);
        let mut instances = self.instances.lock().ok()?;
        let entries = instances.entry(ctx.correlation_id()).or_default();
        let entry = find_or_create_entry(entries, ctx.cancellation());
        if let Some(existing) = entry.values.get(&TypeId::of::<T>()) {
            return Arc::clone(existing).downcast::<T>().ok();
        }
        let stored = Arc::clone(&created);
        entry.values.insert(TypeId::of::<T>(), created);
        stored.downcast::<T>().ok()
    }

    /// Returns the cached instance for `T` without creating one.
    fn cached<T>(&self, ctx: &CallContext) -> Option<Arc<T>>
    where
        T: Any + Send + Sync + 'static,
    {
        let instances = self.instances.lock().ok()?;
        let entries = instances.get(&ctx.correlation_id())?;
        let entry = entries.iter().find(|entry| entry.token.same_token(ctx.cancellation()))?;
        entry
            .values
            .get(&TypeId::of::<T>())
            .and_then(|any| Arc::clone(any).downcast::<T>().ok())
    }

    /// Starts a pipeline invocation scope for `ctx`.
    ///
    /// The returned guard releases the scope on drop, including
    /// when the invocation unwinds; the bucket evicts only when
    /// its last holder leaves.
    pub(crate) fn scope_guard(
        self: &Arc<Self>,
        ctx: &CallContext,
    ) -> RequestScopeGuard {
        self.enter(ctx);
        RequestScopeGuard {
            registry: Arc::clone(self),
            correlation: ctx.correlation_id(),
            token: ctx.cancellation().clone(),
        }
    }

    /// Registers one more in-flight holder for `ctx`'s bucket.
    pub(crate) fn enter(&self, ctx: &CallContext) {
        if let Ok(mut instances) = self.instances.lock() {
            let entries = instances.entry(ctx.correlation_id()).or_default();
            find_or_create_entry(entries, ctx.cancellation()).refs += 1;
        }
    }

    fn leave_entry(&self, correlation: CorrelationId, token: &CancellationToken) {
        if let Ok(mut instances) = self.instances.lock() {
            let mut emptied = false;
            if let Some(entries) = instances.get_mut(&correlation) {
                if let Some(position) =
                    entries.iter().position(|entry| entry.token.same_token(token))
                {
                    entries[position].refs = entries[position].refs.saturating_sub(1);
                    if entries[position].refs == 0 {
                        entries.remove(position);
                    }
                }
                emptied = entries.is_empty();
            }
            if emptied {
                instances.remove(&correlation);
            }
        }
    }

    /// Returns the number of provider types with a registered factory.
    #[must_use]
    pub fn factory_count(&self) -> usize {
        self.factories.lock().map_or(0, |factories| factories.len())
    }

    /// Returns the number of invocation buckets currently cached.
    #[must_use]
    pub fn active_scope_count(&self) -> usize {
        self.instances
            .lock()
            .map_or(0, |instances| instances.values().map(Vec::len).sum())
    }

    /// Resolves or constructs a shared durable-scope instance across requests sharing `group`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`Unavailable`) when creating a new group
    /// exceeds [`MAX_DURABLE_SCOPES`], or (`Internal`) when a lock is poisoned.
    pub fn get_durable<T>(
        &self,
        group: &DurableScopeId,
        ctx: &CallContext,
    ) -> Result<Option<Arc<T>>, DomainError>
    where
        T: Any + Send + Sync + 'static,
    {
        {
            let durable = self.durable.lock().map_err(|_poisoned| {
                DomainError::new(ErrorKind::Internal, "DURABLE_SCOPE_LOCK", "durable scope lock poisoned")
            })?;
            if let Some(bucket) = durable.get(group)
                && let Some(existing) = bucket.get(&TypeId::of::<T>())
            {
                return Ok(Arc::clone(existing).downcast::<T>().ok());
            }
        }
        let factory = {
            let factories = self.factories.lock().map_err(|_poisoned| {
                DomainError::new(ErrorKind::Internal, "REQUEST_SCOPE_LOCK", "request scope lock poisoned")
            })?;
            let Some(factory) = factories.get(&TypeId::of::<T>()) else {
                return Ok(None);
            };
            Arc::clone(factory)
        };
        let created = factory(ctx);
        let mut durable = self.durable.lock().map_err(|_poisoned| {
            DomainError::new(ErrorKind::Internal, "DURABLE_SCOPE_LOCK", "durable scope lock poisoned")
        })?;
        if !durable.contains_key(group) && durable.len() >= if self.max_durable_scopes == 0 { crate::durable_scope::MAX_DURABLE_SCOPES } else { self.max_durable_scopes } {
            return Err(DomainError::new(
                ErrorKind::Unavailable,
                "DURABLE_SCOPE_CAPACITY",
                "durable scope group limit reached",
            ));
        }
        let bucket = durable.entry(group.clone()).or_default();
        if let Some(existing) = bucket.get(&TypeId::of::<T>()) {
            return Ok(Arc::clone(existing).downcast::<T>().ok());
        }
        let stored = Arc::clone(&created);
        bucket.insert(TypeId::of::<T>(), created);
        Ok(stored.downcast::<T>().ok())
    }

    /// Evicts a durable scope group and all cached instances bound to it.
    #[must_use]
    pub fn evict_durable(&self, group: &DurableScopeId) -> bool {
        self.durable
            .lock()
            .is_ok_and(|mut durable| durable.remove(group).is_some())
    }

    /// Returns the number of active durable scope groups.
    #[must_use]
    pub fn durable_scope_count(&self) -> usize {
        self.durable.lock().map_or(0, |durable| durable.len())
    }
}

impl core::fmt::Debug for ScopedProviderRegistry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ScopedProviderRegistry")
            .field("factories", &self.factory_count())
            .field("active_scopes", &self.active_scope_count())
            .finish()
    }
}

/// Eviction guard held for the duration of one pipeline invocation.
pub(crate) struct RequestScopeGuard {
    registry: Arc<ScopedProviderRegistry>,
    correlation: CorrelationId,
    token: CancellationToken,
}

impl Drop for RequestScopeGuard {
    fn drop(&mut self) {
        self.registry.leave_entry(self.correlation, &self.token);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use orion_contracts::{
        CancellationToken, CorrelationId, ErrorKind, ProjectionRole, ReadConsistency, TenantScope,
        Uuid,
    };

    use super::ScopedProviderRegistry;

    #[derive(Debug)]
    struct Counter {
        seq: u64,
    }

    #[derive(Debug)]
    struct Unregistered;

    fn context(byte: u8) -> orion_contracts::CallContext {
        orion_contracts::CallContext::new(
            TenantScope::Global,
            CorrelationId::new(Uuid::from_bytes([byte; 16])),
            CancellationToken::new(),
            ReadConsistency::Primary,
            ProjectionRole::Authenticated,
        )
    }

    fn registry_with_counter() -> (ScopedProviderRegistry, Arc<AtomicU64>) {
        let creations = Arc::new(AtomicU64::new(0));
        let counter = Arc::clone(&creations);
        let registry = ScopedProviderRegistry::new();
        registry
            .register::<Counter>(move |_ctx| {
                let seq = counter.fetch_add(1, Ordering::Relaxed);
                Arc::new(Counter { seq })
            })
            .expect("factory registers");
        (registry, creations)
    }

    #[test]
    fn same_correlation_reuses_one_instance_until_leave() {
        let (registry, creations) = registry_with_counter();
        let ctx = context(3);
        let first = registry.get::<Counter>(&ctx).expect("scoped instance");
        let second = registry.get::<Counter>(&ctx).expect("scoped instance again");
        assert!(Arc::ptr_eq(&first, &second), "same correlation shares one instance");
        assert_eq!(creations.load(Ordering::Relaxed), 1, "factory ran once per correlation");

        registry.leave_entry(ctx.correlation_id(), ctx.cancellation());
        let third = registry.get::<Counter>(&ctx).expect("instance after leave");
        assert!(!Arc::ptr_eq(&first, &third), "leave evicts the cached instance");
        assert_eq!(third.seq, 1, "factory ran again after eviction");
    }

    #[test]
    fn different_correlations_get_different_instances() {
        let (registry, creations) = registry_with_counter();
        let first = registry.get::<Counter>(&context(1)).expect("first correlation");
        let second = registry.get::<Counter>(&context(2)).expect("second correlation");
        assert!(!Arc::ptr_eq(&first, &second), "distinct correlations are isolated");
        assert_eq!(creations.load(Ordering::Relaxed), 2, "one creation per correlation");
        assert_eq!(registry.active_scope_count(), 2, "two buckets cached");
    }

    #[test]
    fn same_correlation_with_distinct_tokens_stays_isolated() {
        let (registry, creations) = registry_with_counter();
        let first = registry.get::<Counter>(&context(4)).expect("first call");
        let second = registry.get::<Counter>(&context(4)).expect("second call");
        assert!(
            !Arc::ptr_eq(&first, &second),
            "identical correlation with a fresh token is a distinct invocation"
        );
        assert_eq!(creations.load(Ordering::Relaxed), 2, "one creation per token identity");
    }

    #[test]
    fn duplicate_registration_and_unregistered_types_are_explicit() {
        let (registry, _creations) = registry_with_counter();
        let error = registry
            .register::<Counter>(|_ctx| Arc::new(Counter { seq: 99 }))
            .expect_err("duplicate registration rejected");
        assert_eq!(error.kind(), ErrorKind::Conflict, "duplicate is a conflict");
        assert_eq!(error.code(), "REQUEST_SCOPE_DUPLICATE", "duplicate code is stable");

        assert!(registry.get::<Unregistered>(&context(5)).is_none(), "unregistered type is absent");
    }

    #[derive(Debug)]
    struct ScopeProbe {
        registry: Arc<ScopedProviderRegistry>,
        seen: Arc<std::sync::Mutex<Vec<(bool, u64)>>>,
    }

    impl orion_contracts::OperationInvoker for ScopeProbe {
        fn invoke<'a>(
            &'a self,
            ctx: &'a orion_contracts::CallContext,
            _call: orion_contracts::OperationCall,
        ) -> orion_contracts::BoxFuture<'a, Result<orion_contracts::OperationOutput, orion_contracts::DomainError>> {
            let first = self.registry.get::<Counter>(ctx).expect("scoped instance");
            let second = self.registry.get::<Counter>(ctx).expect("scoped instance again");
            self.seen
                .lock()
                .expect("seen lock")
                .push((Arc::ptr_eq(&first, &second), first.seq));
            Box::pin(async move {
                Ok(orion_contracts::OperationOutput {
                    status: 200,
                    payload: Vec::new(),
                    metadata: std::collections::BTreeMap::new(),
                })
            })
        }
    }

    #[tokio::test]
    async fn pipeline_evicts_the_scope_between_invocations() {
        use orion_contracts::OperationCall;

        use crate::pipeline::{Pipeline, PipelineRequest};

        let (registry, creations) = registry_with_counter();
        let registry = Arc::new(registry);
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let probe = ScopeProbe { registry: Arc::clone(&registry), seen: Arc::clone(&seen) };
        let mut pipeline = Pipeline::new().with_request_scope(Arc::clone(&registry));
        let ctx = context(9);
        let call = OperationCall {
            operation: String::from("probe.run"),
            payload: Vec::new(),
            metadata: std::collections::BTreeMap::new(),
        };
        let headers = std::collections::BTreeMap::new();

        for _ in 0..2 {
            let request = PipelineRequest::new(&ctx, &call, &probe, &headers, "GET", "/probe");
            pipeline.invoke(request).await.expect("invoke completes");
        }

        assert_eq!(
            *seen.lock().expect("seen lock"),
            vec![(true, 0), (true, 1)],
            "one instance per invocation, evicted between invocations"
        );
        assert_eq!(creations.load(Ordering::Relaxed), 2, "factory ran once per invocation");
        assert_eq!(registry.active_scope_count(), 0, "no bucket leaks after invocations");
    }

    #[tokio::test]
    async fn raw_scope_guard_evicts_on_unwind() {
        let (registry, creations) = registry_with_counter();
        let registry = Arc::new(registry);
        let raw_registry = Arc::clone(&registry);
        let raw_joined = tokio::spawn(async move {
            let ctx = context(10);
            let _guard = raw_registry.scope_guard(&ctx);
            let _instance = raw_registry.get::<Counter>(&ctx).expect("scoped instance");
            panic!("direct task unwind");
        })
        .await;
        assert!(raw_joined.expect_err("raw task panic propagates").is_panic());
        assert_eq!(creations.load(Ordering::Relaxed), 1);
        assert_eq!(registry.active_scope_count(), 0);
    }
}
