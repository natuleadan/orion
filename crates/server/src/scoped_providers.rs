//! Request-scoped, transient, and durable providers resolved per call or group.
//!
//! A request-scoped factory runs lazily at most once per `(CorrelationId,
//! CancellationToken)` via a per-slot `OnceLock`, so concurrent tasks on
//! the same call never construct duplicates while registry locks remain
//! unheld during factory execution. The pipeline attaches a refcounted
//! guard per invocation: the bucket is evicted only when the last
//! in-flight holder leaves (including unwind).

use std::any::{Any, TypeId};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, OnceLock};

use orion_contracts::{CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind};

pub use crate::durable_scope::{DurableScopeId, MAX_DURABLE_SCOPES};

type AnyFactoryCell = Arc<dyn Fn(&CallContext) -> Arc<dyn Any + Send + Sync> + Send + Sync>;
type ValueSlot = Arc<OnceLock<Arc<dyn Any + Send + Sync>>>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum RegistrationKind {
    Scoped,
    Transient,
}

struct RegisteredFactory {
    kind: RegistrationKind,
    build: AnyFactoryCell,
}

struct ScopedEntry {
    token: CancellationToken,
    refs: u32,
    values: HashMap<TypeId, ValueSlot>,
}
type ScopedInstances = HashMap<CorrelationId, Vec<ScopedEntry>>;
type DurableInstances = BTreeMap<DurableScopeId, HashMap<TypeId, ValueSlot>>;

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

/// Registry of factories for request-scoped, transient, and durable provider types.
#[derive(Default)]
pub struct ScopedProviderRegistry {
    factories: Mutex<HashMap<TypeId, RegisteredFactory>>,
    instances: Mutex<ScopedInstances>,
    durable: Mutex<DurableInstances>,
    max_durable_scopes: usize,
    vitals: Option<Arc<crate::admission::ProviderVitals>>,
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

    /// Attaches a [`crate::admission::ProviderVitals`] sink updated on every construction.
    #[must_use]
    pub fn with_vitals(mut self, vitals: Arc<crate::admission::ProviderVitals>) -> Self {
        self.vitals = Some(vitals);
        self
    }

    /// Creates a provider map with no registered factories.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers `factory` for request-scoped provider type `T`.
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
        self.insert_registration::<T>(RegistrationKind::Scoped, factory)
    }

    /// Registers `factory` for transient provider type `T` (constructed fresh on every `get`).
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`Conflict`) when a factory for `T`
    /// is already registered, or (`Internal`) when a lock is poisoned.
    pub fn register_transient<T>(
        &self,
        factory: impl Fn(&CallContext) -> Arc<T> + Send + Sync + 'static,
    ) -> Result<(), DomainError>
    where
        T: Any + Send + Sync + 'static,
    {
        self.insert_registration::<T>(RegistrationKind::Transient, factory)
    }

    /// Replaces an already-registered factory for `T`, preserving its kind.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`NotFound`) when `T` is not registered,
    /// or (`Internal`) when a lock is poisoned.
    pub fn replace<T>(
        &self,
        factory: impl Fn(&CallContext) -> Arc<T> + Send + Sync + 'static,
    ) -> Result<(), DomainError>
    where
        T: Any + Send + Sync + 'static,
    {
        let erased: AnyFactoryCell = Arc::new(move |ctx| {
            let created: Arc<dyn Any + Send + Sync> = factory(ctx);
            created
        });
        let mut factories = self.factories.lock().map_err(|_poisoned| {
            DomainError::new(ErrorKind::Internal, "REQUEST_SCOPE_LOCK", "request scope lock poisoned")
        })?;
        let Some(existing) = factories.get_mut(&TypeId::of::<T>()) else {
            return Err(Self::missing_provider_error::<T>());
        };
        existing.build = erased;
        drop(factories);
        if let Ok(mut durable) = self.durable.lock() {
            for bucket in durable.values_mut() {
                bucket.remove(&TypeId::of::<T>());
            }
        }
        Ok(())
    }

    fn insert_registration<T>(
        &self,
        kind: RegistrationKind,
        factory: impl Fn(&CallContext) -> Arc<T> + Send + Sync + 'static,
    ) -> Result<(), DomainError>
    where
        T: Any + Send + Sync + 'static,
    {
        let erased: AnyFactoryCell = Arc::new(move |ctx| {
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
        factories.insert(TypeId::of::<T>(), RegisteredFactory { kind, build: erased });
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

    /// Returns the instance for `T` under `ctx`, constructing scoped types
    /// at most once per invocation even under concurrent access.
    ///
    /// Returns `None` when no factory is registered for `T` or a
    /// lock is poisoned. The factory runs without registry locks
    /// held, so it may itself resolve other scoped types.
    #[must_use]
    pub fn get<T>(&self, ctx: &CallContext) -> Option<Arc<T>>
    where
        T: Any + Send + Sync + 'static,
    {
        let (kind, factory) = {
            let factories = self.factories.lock().ok()?;
            let entry = factories.get(&TypeId::of::<T>())?;
            (entry.kind, Arc::clone(&entry.build))
        };
        if kind == RegistrationKind::Transient {
            let created = factory(ctx);
            if let Some(vitals) = &self.vitals {
                vitals.record_construct();
            }
            return created.downcast::<T>().ok();
        }
        let slot = {
            let mut instances = self.instances.lock().ok()?;
            let entries = instances.entry(ctx.correlation_id()).or_default();
            let entry = find_or_create_entry(entries, ctx.cancellation());
            Arc::clone(
                entry
                    .values
                    .entry(TypeId::of::<T>())
                    .or_insert_with(|| Arc::new(OnceLock::new())),
            )
        };
        let value = slot.get_or_init(|| {
            let built = factory(ctx);
            if let Some(vitals) = &self.vitals {
                vitals.record_construct();
            }
            built
        });
        Arc::clone(value).downcast::<T>().ok()
    }

    /// Starts a pipeline invocation scope for `ctx`.
    ///
    /// The returned guard releases the scope on drop, including
    /// when the invocation unwinds; the bucket evicts only when
    /// its last holder leaves.
    #[must_use]
    pub fn scope_guard(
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
        let (kind, factory) = {
            let factories = self.factories.lock().map_err(|_poisoned| {
                DomainError::new(ErrorKind::Internal, "REQUEST_SCOPE_LOCK", "request scope lock poisoned")
            })?;
            let Some(entry) = factories.get(&TypeId::of::<T>()) else {
                return Ok(None);
            };
            (entry.kind, Arc::clone(&entry.build))
        };
        if kind == RegistrationKind::Transient {
            let built = factory(ctx);
            if let Some(vitals) = &self.vitals {
                vitals.record_construct();
            }
            return Ok(built.downcast::<T>().ok());
        }
        let slot = {
            let mut durable = self.durable.lock().map_err(|_poisoned| {
                DomainError::new(ErrorKind::Internal, "DURABLE_SCOPE_LOCK", "durable scope lock poisoned")
            })?;
            let cap = if self.max_durable_scopes == 0 {
                crate::durable_scope::MAX_DURABLE_SCOPES
            } else {
                self.max_durable_scopes
            };
            if !durable.contains_key(group) && durable.len() >= cap {
                return Err(DomainError::new(
                    ErrorKind::Unavailable,
                    "DURABLE_SCOPE_CAPACITY",
                    "durable scope group limit reached",
                ));
            }
            let bucket = durable.entry(group.clone()).or_default();
            Arc::clone(
                bucket
                    .entry(TypeId::of::<T>())
                    .or_insert_with(|| Arc::new(OnceLock::new())),
            )
        };
        let value = slot.get_or_init(|| {
            let built = factory(ctx);
            if let Some(vitals) = &self.vitals {
                vitals.record_construct();
            }
            built
        });
        Ok(Arc::clone(value).downcast::<T>().ok())
    }

    /// Resolves a durable-scoped provider `T` using the [`DurableScopeAttachment`]
    /// attached to `ctx` by a [`crate::durable_scope::DurableScopeStrategy`],
    /// returning `Ok(None)` when no durable scope is active on `ctx`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if the durable scope capacity limit is reached.
    pub fn get_active_durable<T: Send + Sync + 'static>(
        &self,
        ctx: &CallContext,
    ) -> Result<Option<Arc<T>>, DomainError> {
        let Some(attached) = crate::durable_scope::active_durable_scope(ctx) else {
            return Ok(None);
        };
        self.get_durable::<T>(attached.id(), ctx)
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

/// Eviction guard held for the duration of one invocation scope.
#[derive(Debug)]
pub struct RequestScopeGuard {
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
#[path = "scoped_providers_tests.rs"]
mod tests;
