//! Provider catalog: three lifetime registries (singleton, transient,
//! request-scoped) with sync/async factories and per-request caching.

use std::any::{Any, TypeId};
use std::collections::BTreeMap;
use std::sync::Arc;

use orion_contracts::BoxFuture;

use crate::error::RuntimeError;

use super::Scope;

type Factory = Box<dyn Fn() -> Arc<dyn Any + Send + Sync> + Send + Sync>;

pub(crate) use super::deferred_ref::DeferredSlot;

/// Cached per-request provider cap (anti-OOM).
pub const MAX_REQUEST_CACHE: usize = 64;

/// Opaque request identity used for per-request provider caching.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RequestId(u64);

impl From<u64> for RequestId {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl RequestId {
    /// Returns the raw request identifier.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

pub(crate) type AsyncFactory =
    Arc<dyn Fn() -> orion_contracts::BoxFuture<'static, Result<Arc<dyn Any + Send + Sync>, RuntimeError>> + Send + Sync>;

pub(crate) enum ProviderBuild {
    Sync(Factory),
    Async(AsyncFactory),
}

pub(crate) struct ProviderRecord {
    pub(crate) deps: Vec<TypeId>,
    pub(crate) build: ProviderBuild,
    pub(crate) cached: Option<Arc<dyn Any + Send + Sync>>,
    pub(crate) eager: bool,
}

pub(crate) struct ProviderHealthCounters {
    pub(crate) constructs: u64,
    pub(crate) errors: u64,
    pub(crate) latest_failure: Option<String>,
}

/// Lightweight DI container enforcing scope safety (`Singleton !-> RequestScope`).
///
/// Providers live in one registry per lifetime policy
/// ([`ProviderCatalog::register_singleton`] /
/// [`ProviderCatalog::register_transient`] /
/// [`ProviderCatalog::register_request_scoped`]), so a singleton
/// structurally cannot hold a request-scoped record: the capture rule
/// is expressed by which registry a registration lands in, with
/// [`ProviderCatalog::validate_scopes`] kept as the dependency-level
/// safety net. [`ProviderCatalog::register`] with an explicit
/// [`Scope`] remains as the dispatching adapter.
#[derive(Default)]
pub struct ProviderCatalog {
    pub(crate) singletons: BTreeMap<TypeId, ProviderRecord>,
    pub(crate) transients: BTreeMap<TypeId, ProviderRecord>,
    pub(crate) request_scoped: BTreeMap<TypeId, ProviderRecord>,
    /// Async registries, separate from the sync ones above: one type
    /// may hold a sync and an async registration at the same time,
    /// each resolved through its own path.
    pub(crate) async_singletons: BTreeMap<TypeId, ProviderRecord>,
    pub(crate) async_transients: BTreeMap<TypeId, ProviderRecord>,
    pub(crate) async_request_scoped: BTreeMap<TypeId, ProviderRecord>,
    pub(crate) request_cache: BTreeMap<(TypeId, u64), (u64, Arc<dyn Any + Send + Sync>)>,
    pub(crate) deferred_slots: BTreeMap<TypeId, DeferredSlot>,
    pub(crate) type_names: BTreeMap<TypeId, &'static str>,
    pub(crate) health: BTreeMap<TypeId, ProviderHealthCounters>,
    pub(crate) tick: u64, pub(crate) request_cache_cap: usize,
}

impl core::fmt::Debug for ProviderCatalog {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProviderCatalog")
            .field("providers", &(self.singletons.len() + self.transients.len() + self.request_scoped.len() + self.async_singletons.len() + self.async_transients.len() + self.async_request_scoped.len()))
            .field("request_cache", &self.request_cache.len())
            .finish_non_exhaustive()
    }
}

impl ProviderCatalog {
 /// Creates an empty [`ProviderCatalog`].
    pub fn new() -> Self {
        Self::default()
    }

 /// Sets the per-request cache capacity (default [`MAX_REQUEST_CACHE`]; `0` restores the default).
 #[must_use]
 pub fn with_request_cache_cap(mut self, cap: usize) -> Self { self.request_cache_cap = cap; self }

 /// Registers a provider with its [`Scope`] and declared dependency [`TypeId`]s.
    pub fn register<T, F>(&mut self, scope: Scope, deps: Vec<TypeId>, factory: F)
    where
        T: Any + Send + Sync + 'static,
        F: Fn() -> T + Send + Sync + 'static,
    {
        match scope {
            Scope::Singleton => self.register_singleton(deps, factory),
            Scope::Transient => self.register_transient(deps, factory),
            Scope::RequestScope => self.register_request_scoped(deps, factory),
        }
    }

    /// Registers a sync singleton (built once, cached).
    pub fn register_singleton<T, F>(&mut self, deps: Vec<TypeId>, factory: F)
    where
        T: Any + Send + Sync + 'static,
        F: Fn() -> T + Send + Sync + 'static,
    {
        self.register_sync(Scope::Singleton, deps, factory);
    }

    /// Registers a sync transient (built fresh on every resolution).
    pub fn register_transient<T, F>(&mut self, deps: Vec<TypeId>, factory: F)
    where
        T: Any + Send + Sync + 'static,
        F: Fn() -> T + Send + Sync + 'static,
    {
        self.register_sync(Scope::Transient, deps, factory);
    }

    /// Registers a sync request-scoped provider.
    pub fn register_request_scoped<T, F>(&mut self, deps: Vec<TypeId>, factory: F)
    where
        T: Any + Send + Sync + 'static,
        F: Fn() -> T + Send + Sync + 'static,
    {
        self.register_sync(Scope::RequestScope, deps, factory);
    }

    fn register_sync<T, F>(&mut self, scope: Scope, deps: Vec<TypeId>, factory: F)
    where
        T: Any + Send + Sync + 'static,
        F: Fn() -> T + Send + Sync + 'static,
    {
        self.type_names.insert(TypeId::of::<T>(), core::any::type_name::<T>());
        let record = ProviderRecord {
            deps,
            build: ProviderBuild::Sync(Box::new(move || Arc::new(factory()))),
            cached: None,
            eager: false,
        };
        self.insert_provider(scope, TypeId::of::<T>(), record);
    }

    /// Inserts `record` into the registry for `scope`, removing any
    /// previous registration of the same type from the other registries.
    pub(crate) fn insert_provider(&mut self, scope: Scope, id: TypeId, record: ProviderRecord) {
        self.singletons.remove(&id);
        self.transients.remove(&id);
        self.request_scoped.remove(&id);
        match scope {
            Scope::Singleton => self.singletons.insert(id, record),
            Scope::Transient => self.transients.insert(id, record),
            Scope::RequestScope => self.request_scoped.insert(id, record),
        };
    }

    /// Inserts an async `record` into the async registry for `scope`,
    /// removing any previous async registration of the same type from
    /// the other async registries. Sync registrations are untouched:
    /// one type may hold a sync and an async registration at once.
    pub(crate) fn insert_async_provider(&mut self, scope: Scope, id: TypeId, record: ProviderRecord) {
        self.async_singletons.remove(&id);
        self.async_transients.remove(&id);
        self.async_request_scoped.remove(&id);
        match scope {
            Scope::Singleton => self.async_singletons.insert(id, record),
            Scope::Transient => self.async_transients.insert(id, record),
            Scope::RequestScope => self.async_request_scoped.insert(id, record),
        };
    }

    /// Returns `true` when `id` is registered under any lifetime policy.
    #[must_use]
    pub(crate) fn contains_provider(&self, id: &TypeId) -> bool {
        self.singletons.contains_key(id) || self.transients.contains_key(id) || self.request_scoped.contains_key(id)
    }

    /// Returns `true` when `id` has an async registration.
    #[must_use]
    pub(crate) fn contains_async_provider(&self, id: &TypeId) -> bool {
        self.async_singletons.contains_key(id) || self.async_transients.contains_key(id) || self.async_request_scoped.contains_key(id)
    }

    /// Looks up an async provider and its lifetime policy.
    pub(crate) fn lookup_async_provider(&self, id: &TypeId) -> Option<(Scope, &ProviderRecord)> {
        if let Some(record) = self.async_singletons.get(id) {
            Some((Scope::Singleton, record))
        } else if let Some(record) = self.async_transients.get(id) {
            Some((Scope::Transient, record))
        } else {
            self.async_request_scoped.get(id).map(|record| (Scope::RequestScope, record))
        }
    }

    /// Looks up a provider and the policy registry it lives in.
    pub(crate) fn lookup_provider(&self, id: &TypeId) -> Option<(Scope, &ProviderRecord)> {
        if let Some(record) = self.singletons.get(id) {
            Some((Scope::Singleton, record))
        } else if let Some(record) = self.transients.get(id) {
            Some((Scope::Transient, record))
        } else {
            self.request_scoped.get(id).map(|record| (Scope::RequestScope, record))
        }
    }

    /// Mutable counterpart of [`Self::lookup_provider`].
    pub(crate) fn lookup_provider_mut(&mut self, id: &TypeId) -> Option<(Scope, &mut ProviderRecord)> {
        if self.singletons.contains_key(id) {
            self.singletons.get_mut(id).map(|record| (Scope::Singleton, record))
        } else if self.transients.contains_key(id) {
            self.transients.get_mut(id).map(|record| (Scope::Transient, record))
        } else {
            self.request_scoped.get_mut(id).map(|record| (Scope::RequestScope, record))
        }
    }

    /// Every registered type id, across the sync and async registries
    /// (a type registered in both appears twice: once per factory kind).
    pub(crate) fn provider_ids(&self) -> Vec<TypeId> {
        self.singletons
            .keys()
            .chain(self.transients.keys())
            .chain(self.request_scoped.keys())
            .chain(self.async_singletons.keys())
            .chain(self.async_transients.keys())
            .chain(self.async_request_scoped.keys())
            .copied()
            .collect()
    }

    /// Registers an async provider without changing the synchronous [`Self::register`] API.
    pub fn register_async<T, F>(&mut self, scope: Scope, factory: F)
    where
        T: Any + Send + Sync + 'static,
        F: Fn() -> BoxFuture<'static, Result<T, RuntimeError>> + Send + Sync + 'static,
    {
        match scope {
            Scope::Singleton => self.register_async_singleton(factory),
            Scope::Transient => self.register_async_transient(factory),
            Scope::RequestScope => self.register_async_request_scoped(factory),
        }
    }

    /// Registers an async singleton.
    pub fn register_async_singleton<T, F>(&mut self, factory: F)
    where
        T: Any + Send + Sync + 'static,
        F: Fn() -> BoxFuture<'static, Result<T, RuntimeError>> + Send + Sync + 'static,
    {
        self.register_async_in(Scope::Singleton, Vec::new(), factory);
    }

    /// Registers an async transient.
    pub fn register_async_transient<T, F>(&mut self, factory: F)
    where
        T: Any + Send + Sync + 'static,
        F: Fn() -> BoxFuture<'static, Result<T, RuntimeError>> + Send + Sync + 'static,
    {
        self.register_async_in(Scope::Transient, Vec::new(), factory);
    }

    /// Registers an async request-scoped provider.
    pub fn register_async_request_scoped<T, F>(&mut self, factory: F)
    where
        T: Any + Send + Sync + 'static,
        F: Fn() -> BoxFuture<'static, Result<T, RuntimeError>> + Send + Sync + 'static,
    {
        self.register_async_in(Scope::RequestScope, Vec::new(), factory);
    }

    pub(crate) fn register_async_in<T, F>(&mut self, scope: Scope, deps: Vec<TypeId>, factory: F)
    where
        T: Any + Send + Sync + 'static,
        F: Fn() -> BoxFuture<'static, Result<T, RuntimeError>> + Send + Sync + 'static,
    {
        self.type_names.insert(TypeId::of::<T>(), core::any::type_name::<T>());
        let erased: AsyncFactory = Arc::new(move || {
            let future = factory();
            Box::pin(async move {
                future.await.map(|value| {
                    let erased: Arc<dyn Any + Send + Sync> = Arc::new(value);
                    erased
                })
            })
        });
        let record = ProviderRecord {
            deps,
            build: ProviderBuild::Async(erased),
            cached: None,
            eager: false,
        };
        self.insert_async_provider(scope, TypeId::of::<T>(), record);
    }

    pub(crate) fn record_construct(&mut self, id: TypeId) {
        let entry = self.health.entry(id).or_insert(ProviderHealthCounters {
            constructs: 0,
            errors: 0,
            latest_failure: None,
        });
        entry.constructs = entry.constructs.saturating_add(1);
    }

    pub(crate) fn record_error(&mut self, id: TypeId, reason: String) {
        let entry = self.health.entry(id).or_insert(ProviderHealthCounters {
            constructs: 0,
            errors: 0,
            latest_failure: None,
        });
        entry.errors = entry.errors.saturating_add(1);
        entry.latest_failure = Some(reason);
    }

    /// Resolves an async provider, caching only successful singletons (clean retry on error).
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError`] when the provider factory fails.
    pub async fn try_resolve_async<T: Any + Send + Sync + 'static>(
        &mut self,
    ) -> Result<Option<Arc<T>>, RuntimeError> {
        let id = TypeId::of::<T>();
        let (factory, scope) = {
            let (scope, entry) = self.lookup_async_provider(&id).ok_or(RuntimeError::ProviderNotFound)?;
            if let Some(cached) = &entry.cached {
                return Ok(Arc::downcast::<T>(Arc::clone(cached)).ok());
            }
            match &entry.build {
                ProviderBuild::Async(factory) => (Arc::clone(factory), scope),
                ProviderBuild::Sync(_) => return Err(RuntimeError::ProviderNotFound),
            }
        };
        let built = match factory().await {
            Ok(built) => built,
            Err(error) => {
                self.record_error(id, error.to_string());
                self.fail_forward(id, error.to_string());
                return Err(error);
            }
        };
        self.record_construct(id);
        if scope == Scope::Singleton
            && let Some(entry) = self.async_singletons.get_mut(&id)
        {
            entry.cached = Some(Arc::clone(&built));
            self.publish_forward(id, &built);
        }
        Ok(Arc::downcast::<T>(built).ok())
    }

 /// Resolves a `RequestScope` provider, caching one instance per [`RequestId`]
 /// while the entry remains cached; after [`Self::release_request`] or
 /// eviction at `MAX_REQUEST_CACHE` (oldest-insertion eviction — hits do
 /// not refresh an entry's position) the provider is rebuilt on next use.
 /// Returns `None` when the provider is absent or has another scope.
    pub fn resolve_scoped<T: Any + Send + Sync + 'static>(
        &mut self,
        request: &RequestId,
    ) -> Option<Arc<T>> {
        let id = TypeId::of::<T>();
        let entry = self.request_scoped.get(&id)?;
        let key = (id, request.get());
        if let Some((_, cached)) = self.request_cache.get_mut(&key) {
            return Arc::downcast::<T>(Arc::clone(cached)).ok();
        }
        let built = match &entry.build {
            ProviderBuild::Sync(factory) => factory(),
            ProviderBuild::Async(_) => return None,
        };
        self.tick = self.tick.saturating_add(1);
        let cache_cap = if self.request_cache_cap == 0 { MAX_REQUEST_CACHE } else { self.request_cache_cap.max(1) };
        if self.request_cache.len() >= cache_cap
            && let Some(evict) = self
                .request_cache
                .iter()
                .min_by_key(|(_, (tick, _))| *tick)
                .map(|(key, _)| *key)
        {
            self.request_cache.remove(&evict);
        }
        self.request_cache.insert(key, (self.tick, Arc::clone(&built)));
        self.record_construct(id);
        Arc::downcast::<T>(built).ok()
    }

 /// Releases every cached instance associated with `request`.
    pub fn release_request(&mut self, request: &RequestId) {
        let id = request.get();
        self.request_cache.retain(|(_, request_id), _| *request_id != id);
    }

 /// Returns the number of cached per-request instances.
    #[must_use]
    pub fn request_cache_len(&self) -> usize {
        self.request_cache.len()
    }


 /// Optionally resolves a provider (`None` if not registered).
    pub fn try_resolve<T: Any + Send + Sync + 'static>(&mut self) -> Option<Arc<T>> {
        let id = TypeId::of::<T>();
        if self.request_scoped.contains_key(&id) {
            return None;
        }
        let (scope, entry) = self.lookup_provider_mut(&id)?;
        let mut newly_built = false;
        let raw = match scope {
            Scope::Singleton => {
                if let Some(ref c) = entry.cached {
                    Arc::clone(c)
                } else if let ProviderBuild::Sync(factory) = &entry.build {
                    let built = factory();
                    entry.cached = Some(Arc::clone(&built));
                    newly_built = true;
                    built
                } else {
                    return None;
                }
            }
            Scope::Transient => match &entry.build {
                ProviderBuild::Sync(factory) => {
                    newly_built = true;
                    factory()
                }
                ProviderBuild::Async(_) => return None,
            },
            Scope::RequestScope => return None,
        };
        if newly_built {
            self.record_construct(id);
        }
        if scope == Scope::Singleton {
            self.publish_forward(id, &raw);
        }
        Arc::downcast::<T>(raw).ok()
    }
}

