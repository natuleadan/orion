//! 7 pipeline stages, 15 lifecycle hooks, DI scopes, `OrionPlugin`, and topological rollback.

use std::any::{Any, TypeId};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::error::RuntimeError;
#[cfg(feature = "parallel")]
use crate::parallel::ParallelExecutor;
use orion_contracts::BoxFuture;

/// Canonical 7-stage request processing pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[expect(clippy::exhaustive_enums, reason = "fixed 7-stage request pipeline")]
pub enum PipelineStage {
 /// Stage 1: edge transport decode.
    Ingress = 1,
 /// Stage 2: security & host normalization.
    Security = 2,
 /// Stage 3: authentication & session resolution.
    Auth = 3,
 /// Stage 4: RBAC/ReBAC authorization guards.
    AccessGate = 4,
 /// Stage 5: resilience (rate-limit, bulkhead, idempotency).
    Resilience = 5,
 /// Stage 6: application operation invocation.
    Handler = 6,
 /// Stage 7: error translation and telemetry emission.
    Egress = 7,
}

/// Complete set of 15 lifecycle hooks across startup, request, shutdown, and dynamic modules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[expect(clippy::exhaustive_enums, reason = "fixed 15 lifecycle hooks")]
pub enum LifecycleHook {
 /// Startup 1: module configuration.
    OnModuleConfigure,
 /// Startup 2: async module initialization.
    AsyncModuleInit,
 /// Startup 3: eager module initialization.
    OnModuleInit,
 /// Startup 4: application bootstrap.
    OnApplicationBootstrap,
 /// Startup 5: server bound and ready.
    ListenerReady,
 /// Request 1: request scope created.
    OnRequestInit,
 /// Request 2: centralized error observation.
    OnError,
 /// Request 3: guard denied access.
    OnGuardDenied,
 /// Request 4: request scope dropped.
    OnRequestDestroy,
 /// Shutdown 1: idempotent pre-shutdown (`/_ready` -> 503).
    BeforeShutdown,
 /// Shutdown 2: reverse-order module teardown.
    OnModuleDestroy,
 /// Shutdown 3: application shutdown hook.
    OnAppShutdown,
 /// Shutdown 4: final cleanup hook.
    AfterShutdown,
 /// Dynamic 1: module dynamically loaded.
    OnModuleLoad,
 /// Dynamic 2: module dynamically unloaded.
    OnModuleUnload,
}

/// Dependency injection lifetime scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "canonical 3-scope DI container")]
pub enum Scope {
 /// Shared singleton instance across the application.
    Singleton,
 /// Fresh instance constructed on every resolution.
    Transient,
 /// Per-request scoped instance (cannot be captured by `Singleton`).
    RequestScope,
}

/// Plugin error severity distinguishing fatal startup failure from degradable failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "fatal vs degradable plugin outcome")]
pub enum ExtensionFault {
 /// Aborts application startup.
    Fatal,
 /// Logged/degraded without aborting startup.
    Degradable,
}

impl core::fmt::Display for ExtensionFault {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Fatal => f.write_str("fatal plugin failure"),
            Self::Degradable => f.write_str("degradable plugin failure"),
        }
    }
}

impl std::error::Error for ExtensionFault {}

/// Explicit plugin contract (`app.plugin(P)`).
pub trait OrionPlugin: Send + Sync {
 /// Plugin identifier.
    fn name(&self) -> &'static str;
 /// Configures plugin state prior to registration.
 ///
 /// # Errors
 ///
 /// Returns [`ExtensionFault`] on failure.
    fn configure(&self) -> Result<(), ExtensionFault>;
 /// Registers providers/hooks into the runtime.
 ///
 /// # Errors
 ///
 /// Returns [`ExtensionFault`] on failure.
    fn register(&self) -> Result<(), ExtensionFault>;
 /// Releases plugin resources during shutdown.
    fn shutdown(&self);
}

type Factory = Box<dyn Fn() -> Arc<dyn Any + Send + Sync> + Send + Sync>;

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

struct ProviderEntry {
    scope: Scope,
    deps: Vec<TypeId>,
    factory: Factory,
    cached: Option<Arc<dyn Any + Send + Sync>>,
}

type AsyncFactory =
    Arc<dyn Fn() -> BoxFuture<'static, Result<Arc<dyn Any + Send + Sync>, RuntimeError>> + Send + Sync>;

struct AsyncProviderEntry {
    scope: Scope,
    factory: AsyncFactory,
    cached: Option<Arc<dyn Any + Send + Sync>>,
}

/// Lightweight DI container enforcing scope safety (`Singleton !-> RequestScope`) and `Transient`.
#[derive(Default)]
pub struct ProviderCatalog {
    entries: BTreeMap<TypeId, ProviderEntry>,
    async_entries: BTreeMap<TypeId, AsyncProviderEntry>,
    request_cache: BTreeMap<(TypeId, u64), (u64, Arc<dyn Any + Send + Sync>)>,
    tick: u64,
}

impl core::fmt::Debug for ProviderCatalog {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProviderCatalog")
            .field("providers", &self.entries.len())
            .field("request_cache", &self.request_cache.len())
            .finish_non_exhaustive()
    }
}

impl ProviderCatalog {
 /// Creates an empty [`ProviderCatalog`].
    pub fn new() -> Self {
        Self::default()
    }

 /// Registers a provider with its [`Scope`] and declared dependency [`TypeId`]s.
    pub fn register<T, F>(&mut self, scope: Scope, deps: Vec<TypeId>, factory: F)
    where
        T: Any + Send + Sync + 'static,
        F: Fn() -> T + Send + Sync + 'static,
    {
        self.entries.insert(
            TypeId::of::<T>(),
            ProviderEntry {
                scope,
                deps,
                factory: Box::new(move || Arc::new(factory())),
                cached: None,
            },
        );
    }

    /// Registers an async provider without changing the synchronous [`Self::register`] API.
    pub fn register_async<T, F>(&mut self, scope: Scope, factory: F)
    where
        T: Any + Send + Sync + 'static,
        F: Fn() -> BoxFuture<'static, Result<T, RuntimeError>> + Send + Sync + 'static,
    {
        let erased: AsyncFactory = Arc::new(move || {
            let future = factory();
            Box::pin(async move {
                future.await.map(|value| {
                    let erased: Arc<dyn Any + Send + Sync> = Arc::new(value);
                    erased
                })
            })
        });
        self.async_entries.insert(
            TypeId::of::<T>(),
            AsyncProviderEntry {
                scope,
                factory: erased,
                cached: None,
            },
        );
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
            let entry = self
                .async_entries
                .get(&id)
                .ok_or(RuntimeError::ProviderNotFound)?;
            if let Some(cached) = &entry.cached {
                return Ok(Arc::downcast::<T>(Arc::clone(cached)).ok());
            }
            (Arc::clone(&entry.factory), entry.scope)
        };
        let built = factory().await?;
        if scope == Scope::Singleton
            && let Some(entry) = self.async_entries.get_mut(&id)
        {
            entry.cached = Some(Arc::clone(&built));
        }
        Ok(Arc::downcast::<T>(built).ok())
    }

 /// Resolves a `RequestScope` provider, caching one instance per [`RequestId`].
 /// Returns `None` when the provider is absent or has another scope.
    pub fn resolve_scoped<T: Any + Send + Sync + 'static>(
        &mut self,
        request: &RequestId,
    ) -> Option<Arc<T>> {
        let id = TypeId::of::<T>();
        let entry = self.entries.get(&id)?;
        if entry.scope != Scope::RequestScope {
            return None;
        }
        let key = (id, request.get());
        if let Some((_, cached)) = self.request_cache.get_mut(&key) {
            return Arc::downcast::<T>(Arc::clone(cached)).ok();
        }
        let built = (entry.factory)();
        self.tick = self.tick.saturating_add(1);
        if self.request_cache.len() >= MAX_REQUEST_CACHE
            && let Some(evict) = self
                .request_cache
                .iter()
                .min_by_key(|(_, (tick, _))| *tick)
                .map(|(key, _)| *key)
        {
            self.request_cache.remove(&evict);
        }
        self.request_cache.insert(key, (self.tick, Arc::clone(&built)));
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

 /// Validates that no `Singleton` depends on a `RequestScope` provider.
 ///
 /// # Errors
 ///
 /// Returns [`RuntimeError::SingletonRequestCapture`] on invalid scope capture.
    pub fn validate_scopes(&self) -> Result<(), RuntimeError> {
        for entry in self.entries.values() {
            if entry.scope == Scope::Singleton {
                for dep_id in &entry.deps {
                    if let Some(dep) = self.entries.get(dep_id)
                        && dep.scope == Scope::RequestScope
                    {
                        return Err(RuntimeError::SingletonRequestCapture);
                    }
                }
            }
        }
        Ok(())
    }

 /// Optionally resolves a provider (`None` if not registered).
    pub fn try_resolve<T: Any + Send + Sync + 'static>(&mut self) -> Option<Arc<T>> {
        let id = TypeId::of::<T>();
        let entry = self.entries.get_mut(&id)?;
        let raw = match entry.scope {
            Scope::Singleton => {
                if let Some(ref c) = entry.cached {
                    Arc::clone(c)
                } else {
                    let built = (entry.factory)();
                    entry.cached = Some(Arc::clone(&built));
                    built
                }
            }
            Scope::Transient | Scope::RequestScope => (entry.factory)(),
        };
        Arc::downcast::<T>(raw).ok()
    }
}

/// Condition controlling dynamic module registration via [`ModuleGraph::declare_conditional`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "binary module registration condition")]
pub enum ModuleCondition {
 /// Register module into the graph.
    Enabled,
 /// Skip module registration.
    Disabled,
}

/// Module DAG with cycle detection, dynamic imports and reverse teardown.
#[derive(Debug, Default)]
pub struct ModuleGraph {
    nodes: BTreeMap<&'static str, Vec<&'static str>>,
    lazy_nodes: BTreeMap<&'static str, Vec<&'static str>>,
    started: Vec<&'static str>,
    shutting_down: AtomicBool,
}

impl ModuleGraph {
 /// Creates an empty [`ModuleGraph`].
    pub fn new() -> Self {
        Self::default()
    }

 /// Registers a module and its dependencies.
    pub fn add_module(&mut self, name: &'static str, deps: Vec<&'static str>) {
        self.nodes.insert(name, deps);
    }

 /// Conditionally registers a module (`declare_conditional`).
    pub fn declare_conditional(
        &mut self,
        condition: ModuleCondition,
        name: &'static str,
        deps: Vec<&'static str>,
    ) {
        if condition == ModuleCondition::Enabled {
            self.add_module(name, deps);
        }
    }

 /// Registers a module lazily without including it in the next boot order.
    pub fn declare_deferred(&mut self, name: &'static str, deps: Vec<&'static str>) {
        self.lazy_nodes.insert(name, deps);
    }

 /// Activates a lazy module so the next boot order includes it.
 ///
 /// # Errors
 ///
 /// Returns [`RuntimeError::ProviderNotFound`] when the module was not imported lazily.
    pub fn activate_lazy(&mut self, name: &'static str) -> Result<(), RuntimeError> {
        let deps = self
            .lazy_nodes
            .remove(name)
            .ok_or(RuntimeError::ProviderNotFound)?;
        self.add_module(name, deps);
        Ok(())
    }

 /// Computes topological startup waves and detects dependency cycles.
 ///
 /// # Errors
 ///
 /// Returns [`RuntimeError::DiCycleDetected`] if a cycle exists.
    pub fn boot_order(&mut self) -> Result<Vec<&'static str>, RuntimeError> {
        let mut temp = BTreeSet::new();
        let mut perm = BTreeSet::new();
        let mut order = Vec::new();
        let keys: Vec<&'static str> = self.nodes.keys().copied().collect();
        for k in keys {
            self.visit(k, &mut temp, &mut perm, &mut order)?;
        }
        self.started.clone_from(&order);
        Ok(order)
    }
    /// Computes topological startup waves: each module starts after its dependencies.
    #[cfg(feature = "parallel")]
    #[must_use]
    pub fn boot_waves(&self) -> Vec<Vec<&'static str>> {
        let mut levels: BTreeMap<&'static str, usize> = BTreeMap::new();
        let mut remaining: Vec<&'static str> = self.nodes.keys().copied().collect();
        while !remaining.is_empty() {
            let (mut progressed, mut next) = (false, Vec::new());
            for &node in &remaining {
                let deps = self.nodes.get(node).map_or(&[][..], Vec::as_slice);
                if deps.iter().all(|dep| levels.contains_key(dep)) {
                    let level = deps.iter().filter_map(|dep| levels.get(dep).copied()).max()
                        .map_or(0, |max| max.saturating_add(1));
                    levels.insert(node, level); progressed = true;
                } else {
                    next.push(node);
                }
            }
            if !progressed { break; }
            remaining = next;
        }
        let max = levels.values().copied().max().unwrap_or(0);
        let mut waves = vec![Vec::new(); max.saturating_add(1)];
        for (node, level) in levels {
            if let Some(wave) = waves.get_mut(level) { wave.push(node); }
        }
        waves.into_iter().filter(|wave| !wave.is_empty()).collect()
    }
    /// Boots modules in waves, rolling back `OnModuleDestroy` on failure.
    /// # Errors
    /// Returns [`RuntimeError::DiCycleDetected`] on a cycle, or the init failure.
    #[cfg(feature = "parallel")]
    pub fn boot_parallel<F, G>(&mut self, executor: &ParallelExecutor, on_init: F, on_destroy: G)
        -> Result<Vec<Vec<&'static str>>, RuntimeError>
    where F: Fn(&'static str) -> Result<(), RuntimeError> + Sync, G: Fn(&'static str) + Sync {
        self.boot_order()?;
        let waves = self.boot_waves();
        let mut started: Vec<&'static str> = Vec::new();
        for wave in &waves {
            let results: Vec<_> = executor.run_waves(vec![wave.clone()], &on_init)
                .into_iter().flatten().collect();
            if let Some(Err(err)) = results.iter().find(|result| result.is_err()) {
                let failure = err.clone();
                for (module, result) in wave.iter().zip(results) {
                    if result.is_ok() { on_destroy(module); } }
                for module in started.iter().rev() { on_destroy(module); }
                self.started.clear(); return Err(failure);
            }
            started.extend(wave.iter().copied());
        }
        self.started = started;
        Ok(waves)
    }
 /// Returns teardown order (strict reverse of started modules) idempotently.
    pub fn begin_shutdown(&self) -> Option<Vec<&'static str>> {
        if self.shutting_down.swap(true, Ordering::AcqRel) {
            return None;
        }
        let mut rev = self.started.clone();
        rev.reverse();
        Some(rev)
    }

    fn visit(
        &self,
        node: &'static str,
        temp: &mut BTreeSet<&'static str>,
        perm: &mut BTreeSet<&'static str>,
        order: &mut Vec<&'static str>,
    ) -> Result<(), RuntimeError> {
        if perm.contains(node) {
            return Ok(());
        }
        if !temp.insert(node) {
            return Err(RuntimeError::DiCycleDetected);
        }
        if let Some(deps) = self.nodes.get(node) {
            for &dep in deps {
                self.visit(dep, temp, perm, order)?;
            }
        }
        temp.remove(node);
        perm.insert(node);
        order.push(node);
        Ok(())
    }
}

#[path = "lifecycle/guard_ref.rs"]
mod guard_ref;
pub use guard_ref::GuardRef;

pub enum LifecycleEvent {
    /// A route entered the router; the event carries its pattern template.
    RouteDeclared,
    /// A named route entered the router; the event carries its registered name.
    RouteNamed,
    /// A route group was opened under a prefix shared by its members.
    GroupDeclared,
    /// An invoker was mounted so its routes answer below a prefix.
    MountDeclared,

    /// Wiring finished: every module reported itself configured.
    ModuleConfigured,
    /// Asynchronous module initialization completed.
    ModulesAsyncInitialized,
    /// Eager module initialization completed.
    ModuleInitialized,
    /// The composition root completed bootstrap and is about to serve.
    ApplicationBooted,
    /// The listener is bound; traffic may now be accepted.
    ListenerReady,

    /// A request entered handling and its per-request scope exists.
    RequestOpened,
    /// A guard stopped the request before handling.
    AccessRefused {
        /// Which guard (or guard-less origin) denied access.
        guard: guard_ref::GuardRef,
    },
    /// Handling raised a fault at the pipeline boundary.
    RequestFaulted,
    /// The per-request scope was released, whatever the outcome was.
    RequestClosed,

    /// Shutdown was signalled; readiness flips before draining begins.
    PreShutdown,
    /// Modules release what startup acquired, newest first.
    ModuleTeardown,
    /// The teardown sequence ran to completion.
    ApplicationStopped,
    /// Nothing remains registered; the runtime is fully stopped.
    ShutdownComplete,

    /// A module finished loading at runtime, after initial wiring.
    ModuleLoaded,
    /// A module unloaded at runtime and its registrations are gone.
    ModuleUnloaded,
}

