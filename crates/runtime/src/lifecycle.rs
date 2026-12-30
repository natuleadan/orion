//! 7 pipeline stages, 19 lifecycle hooks, DI scopes, `OrionPlugin`, and topological rollback.

#[path = "lifecycle_diagnostic.rs"]
mod diagnostic;
pub use diagnostic::{BootFailureKind, CulpritEdge, PartialBootGraph};

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};

use crate::error::RuntimeError;

#[path = "lifecycle/catalog.rs"]
mod catalog;
#[path = "lifecycle/container_ext.rs"]
mod container_ext;
#[path = "lifecycle/discovery.rs"]
mod discovery;
#[path = "lifecycle/deferred_ref.rs"]
mod deferred_ref;
#[path = "lifecycle/guard_ref.rs"]
mod guard_ref;
#[path = "lifecycle/isolated.rs"]
mod isolated;
#[cfg(feature = "parallel")]
#[path = "lifecycle/parallel_boot.rs"]
mod parallel_boot;

pub use catalog::{MAX_REQUEST_CACHE, ProviderCatalog, RequestId};
pub use container_ext::{ProviderInventoryEntry, ProviderVitalEntry};
pub(crate) use catalog::{ProviderBuild, ProviderRecord};
pub use deferred_ref::{DeferredRef, DeferredRefState, DeferredWait};
pub use guard_ref::GuardRef;
pub use isolated::PortDeclarations;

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

/// Moments an announcer can report while an application is wired, served,
/// and torn down.
///
/// Variants are grouped by announcer (wiring, startup, request handling,
/// teardown, live module changes); when several moments must fire in a
/// fixed sequence, that sequence is spelled out in the hook arrays of
/// `crate::hooks`, not inferred from declaration order here.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[expect(clippy::exhaustive_enums, reason = "fixed lifecycle hook set")]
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
        guard: GuardRef,
    },
    /// Handling raised a fault at the pipeline boundary.
    RequestFaulted,
    /// The peer disconnected mid-request before a response could be written.
    RequestAborted,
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
 /// A plugin with the same stable name is already registered.
    Duplicate,
}

impl core::fmt::Display for ExtensionFault {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Fatal => f.write_str("fatal plugin failure"),
            Self::Degradable => f.write_str("degradable plugin failure"),
            Self::Duplicate => f.write_str("duplicate plugin name"),
        }
    }
}

impl std::error::Error for ExtensionFault {}

/// Explicit plugin contract (`app.plugin(P)`).
pub trait OrionPlugin: Send + Sync {
 /// Plugin identifier.
    fn name(&self) -> &'static str;
 /// Plugin version reported alongside diagnostics.
    fn version(&self) -> &'static str {
        "0.0.0"
    }
 /// Configures plugin state prior to registration.
 ///
 /// # Errors
 ///
 /// Returns [`ExtensionFault`] on failure.
    fn configure(&self) -> Result<(), ExtensionFault>;
 /// Finalizes registration after configuration; returns a fault to roll back.
 ///
 /// The contract is an ordering marker only: `register` receives no container
 /// or registry and cannot add providers, routes or hooks itself. Real plugin
 /// contributions are made through configured hooks and the runtime surfaces
 /// available to the consumer. Duplicate names are rejected by boot before
 /// any `configure` runs.
 ///
 /// # Errors
 ///
 /// Returns [`ExtensionFault`] on failure.
    fn register(&self) -> Result<(), ExtensionFault>;
 /// Releases plugin resources during shutdown.
    fn shutdown(&self);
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

 /// Registers a module and its dependencies, rejecting duplicate module names.
 ///
 /// # Errors
 ///
 /// Returns [`RuntimeError::ProviderAlreadyRegistered`] when `name` is already present.
    pub fn try_add_module(
        &mut self,
        name: &'static str,
        deps: Vec<&'static str>,
    ) -> Result<(), RuntimeError> {
        if self.nodes.contains_key(name) {
            return Err(RuntimeError::ProviderAlreadyRegistered);
        }
        self.nodes.insert(name, deps);
        Ok(())
    }

    /// Replaces an existing registered module's dependency list, failing if unregistered.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::ProviderNotFound`] when `name` is not registered.
    pub fn replace_module(
        &mut self,
        name: &'static str,
        deps: Vec<&'static str>,
    ) -> Result<(), RuntimeError> {
        if !self.nodes.contains_key(name) {
            return Err(RuntimeError::ProviderNotFound);
        }
        self.nodes.insert(name, deps);
        Ok(())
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

    /// Returns an activated lazy module to the inactive pool.
    pub fn deactivate_lazy(&mut self, name: &'static str) {
        if let Some(deps) = self.nodes.remove(name) {
            self.lazy_nodes.insert(name, deps);
        }
    }

    /// Computes topological startup order without mutating `started` state (dry-run preview).
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::DiCycleDetected`] if a cycle exists, or
    /// [`RuntimeError::ProviderNotFound`] if a declared dependency was not registered.
    pub fn preview_boot_order(&self) -> Result<Vec<&'static str>, RuntimeError> {
        let mut temp = BTreeSet::new();
        let mut perm = BTreeSet::new();
        let mut order = Vec::new();
        let keys: Vec<&'static str> = self.nodes.keys().copied().collect();
        for k in keys {
            self.visit(k, &mut temp, &mut perm, &mut order)?;
        }
        Ok(order)
    }

 /// Computes topological startup waves and detects dependency cycles or missing modules.
 ///
 /// # Errors
 ///
 /// Returns [`RuntimeError::DiCycleDetected`] if a cycle exists, or
 /// [`RuntimeError::ProviderNotFound`] if a declared dependency was not registered.
    pub fn boot_order(&mut self) -> Result<Vec<&'static str>, RuntimeError> {
        let order = self.preview_boot_order()?;
        self.started.clone_from(&order);
        Ok(order)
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
        let Some(deps) = self.nodes.get(node) else {
            return Err(RuntimeError::ProviderNotFound);
        };
        for &dep in deps {
            self.visit(dep, temp, perm, order)?;
        }
        temp.remove(node);
        perm.insert(node);
        order.push(node);
        Ok(())
    }
}
