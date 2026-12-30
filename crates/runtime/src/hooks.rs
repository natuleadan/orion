//! Operative lifecycle hook dispatch and plugin registration with reverse rollback.

use std::sync::Arc;

use crate::error::RuntimeError;
use crate::lifecycle::{GuardRef, LifecycleEvent, OrionPlugin, ExtensionFault};

#[path = "hooks/dynamic.rs"]
mod dynamic;
#[path = "hooks/event.rs"]
mod event;
#[path = "hooks/isolation.rs"]
mod isolation;

pub use dynamic::DynamicModuleLoader;
pub use event::HookEvent;
pub use isolation::{HookFailure, HookFault, IsolationReport, SystemClock};

type Observer = Arc<dyn Fn(LifecycleEvent) + Send + Sync>;
type EventObserver = Arc<dyn Fn(&HookEvent) + Send + Sync>;

/// Startup hooks emitted before the server is ready (all but `ListenerReady`).
pub const PRE_READY_STARTUP_HOOKS: [LifecycleEvent; 4] = [
    LifecycleEvent::ModuleConfigured,
    LifecycleEvent::ModulesAsyncInitialized,
    LifecycleEvent::ModuleInitialized,
    LifecycleEvent::ApplicationBooted,
];

/// Ordered hook sequence used during application startup.
pub const STARTUP_HOOKS: [LifecycleEvent; 5] = [
    LifecycleEvent::ModuleConfigured,
    LifecycleEvent::ModulesAsyncInitialized,
    LifecycleEvent::ModuleInitialized,
    LifecycleEvent::ApplicationBooted,
    LifecycleEvent::ListenerReady,
];

/// Ordered hook sequence used during application shutdown.
pub const SHUTDOWN_HOOKS: [LifecycleEvent; 4] = [
    LifecycleEvent::PreShutdown,
    LifecycleEvent::ModuleTeardown,
    LifecycleEvent::ApplicationStopped,
    LifecycleEvent::ShutdownComplete,
];

/// Emission order of the full lifecycle over one application run.
///
/// Startup and shutdown moments keep their runtime sequence here; the
/// declaration order of [`LifecycleEvent`] only groups variants by
/// announcer and carries no timing meaning of its own. Named-route
/// declarations ride `RouteDeclared`'s sibling `RouteNamed`, whose
/// payload travels on the event (template, name, method).
pub const ALL_HOOKS: [LifecycleEvent; 20] = [
    LifecycleEvent::ModuleConfigured,
    LifecycleEvent::ModulesAsyncInitialized,
    LifecycleEvent::ModuleInitialized,
    LifecycleEvent::ApplicationBooted,
    LifecycleEvent::ListenerReady,
    LifecycleEvent::RequestOpened,
    LifecycleEvent::RequestFaulted,
    LifecycleEvent::RequestAborted,
    LifecycleEvent::AccessRefused { guard: GuardRef::Named(String::new()) },
    LifecycleEvent::RequestClosed,
    LifecycleEvent::PreShutdown,
    LifecycleEvent::ModuleTeardown,
    LifecycleEvent::ApplicationStopped,
    LifecycleEvent::ShutdownComplete,
    LifecycleEvent::ModuleLoaded,
    LifecycleEvent::ModuleUnloaded,
    LifecycleEvent::RouteDeclared,
    LifecycleEvent::RouteNamed,
    LifecycleEvent::GroupDeclared,
    LifecycleEvent::MountDeclared,
];

/// No-op-by-default observer registry for all 19 lifecycle hooks.
#[derive(Default)]
pub struct HookRegistry {
    observers: Vec<(&'static str, LifecycleEvent, Observer)>,
    event_observers: Vec<(&'static str, LifecycleEvent, EventObserver)>,
    emissions: core::sync::atomic::AtomicU64,
    listener_ready_emitted: core::sync::atomic::AtomicBool,
    pre_shutdown_emitted: core::sync::atomic::AtomicBool,
    shutdown_complete_error_emitted: core::sync::atomic::AtomicBool,
    shutdown_timeout_ms: core::sync::atomic::AtomicU64,
    last_shutdown_report: std::sync::Mutex<Option<IsolationReport>>,
}

impl core::fmt::Debug for HookRegistry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HookRegistry")
            .field("observers", &(self.observers.len() + self.event_observers.len()))
            .field("emissions", &self.emissions.load(core::sync::atomic::Ordering::Relaxed))
            .field("shutdown_complete_error_emitted", &self.shutdown_complete_error_emitted.load(core::sync::atomic::Ordering::Relaxed))
            .field("listener_ready_emitted", &self.listener_ready_emitted.load(core::sync::atomic::Ordering::Relaxed))
            .field("pre_shutdown_emitted", &self.pre_shutdown_emitted.load(core::sync::atomic::Ordering::Relaxed))
            .field("shutdown_timeout_ms", &self.shutdown_timeout_ms.load(core::sync::atomic::Ordering::Relaxed))
            .field(
                "last_shutdown_report",
                &self.last_shutdown_report.lock().is_ok_and(|slot| slot.is_some()),
            )
            .finish()
    }
}

fn same_hook(subscribed: &LifecycleEvent, emitted: &LifecycleEvent) -> bool {
    match (subscribed, emitted) {
        (LifecycleEvent::AccessRefused { .. }, LifecycleEvent::AccessRefused { .. }) => true,
        _ => subscribed == emitted,
    }
}

impl HookRegistry {
 /// Creates a registry with no observers (all hooks are no-ops).
    pub fn new() -> Self {
        Self::default()
    }

 /// Subscribes `observer` to `hook` under a stable identifier.
    pub fn subscribe(
        &mut self,
        id: &'static str,
        hook: LifecycleEvent,
        observer: impl Fn(LifecycleEvent) + Send + Sync + 'static,
    ) {
        self.observers.push((id, hook, Arc::new(observer)));
    }

    /// Subscribes a rich payload observer to `hook` under a stable identifier.
    pub fn subscribe_event(
        &mut self,
        id: &'static str,
        hook: LifecycleEvent,
        observer: impl Fn(&HookEvent) + Send + Sync + 'static,
    ) {
        self.event_observers.push((id, hook, Arc::new(observer)));
    }

 /// Emits a hook to its subscribers in registration order and returns their identifiers.
    ///
    /// `AccessRefused` matches by discriminant: a subscriber
    /// registered for any guard name observes every guard denial
    /// (the delivered value carries the actual denying guard).
    pub fn emit(&self, hook: &LifecycleEvent) -> Vec<&'static str> {
        self.emit_event(&HookEvent::new(hook.clone()))
    }

    /// Emits a structured [`HookEvent`] to event observers in registration order.
    pub fn emit_event(&self, event: &HookEvent) -> Vec<&'static str> {
        let hook = event.hook();
        self.emissions.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        let mut fired: Vec<&'static str> = self
            .observers
            .iter()
            .filter(|(_, subscribed, _)| same_hook(subscribed, hook))
            .map(|(id, _, observer)| {
                observer(hook.clone());
                *id
            })
            .collect();
        for (id, subscribed, observer) in &self.event_observers {
            if same_hook(subscribed, hook) {
                observer(event);
                fired.push(*id);
            }
        }
        fired
    }

    /// Total number of plain `emit` calls against this registry.
    ///
    /// Isolated dispatch (the once-only serving emissions and
    /// isolated shutdown) does not increment this counter; its
    /// outcomes live in [`Self::last_shutdown_report`] instead.
    #[must_use]
    pub fn emission_count(&self) -> u64 {
        self.emissions.load(core::sync::atomic::Ordering::Relaxed)
    }

    /// Claims the single `ListenerReady` emission, returning `true` once.
    fn mark_listener_ready(&self) -> bool {
        !self.listener_ready_emitted.swap(true, core::sync::atomic::Ordering::Relaxed)
    }

    /// Claims the single `PreShutdown` emission, returning `true` once.
    fn mark_pre_shutdown(&self) -> bool {
        !self.pre_shutdown_emitted.swap(true, core::sync::atomic::Ordering::Relaxed)
    }

    /// Emits `ListenerReady` if it has not fired yet on this registry.
    ///
    /// Returns `true` when this call claimed the emission. Serving
    /// compositions call this after the listener is bound; the
    /// startup sequence skips the hook once it has fired. Dispatch
    /// is isolated: a panicking observer is contained and recorded
    /// in [`Self::last_shutdown_report`] instead of aborting the
    /// serving path.
    #[must_use]
    pub fn emit_listener_ready_once(&self) -> bool {
        if self.mark_listener_ready() {
            let report = self.emit_isolated(
                &LifecycleEvent::ListenerReady,
                self.shutdown_timeout_ms(),
                &SystemClock::new(),
            );
            self.merge_into_last_shutdown_report(report);
            true
        } else {
            false
        }
    }

    /// Like [`Self::emit_listener_ready_once`], carrying the bound listen
    /// address in the event payload.
    #[must_use]
    pub fn emit_listener_ready_once_with_addr(&self, addr: &str) -> bool {
        if self.mark_listener_ready() {
            let event = HookEvent::new(LifecycleEvent::ListenerReady).with_bound_addr(addr);
            let report = self.emit_event_isolated(&event, self.shutdown_timeout_ms(), &SystemClock::new());
            self.merge_into_last_shutdown_report(report);
            true
        } else {
            false
        }
    }

    /// Emits `PreShutdown` if it has not fired yet on this registry.
    ///
    /// Returns `true` when this call claimed the emission. Serving
    /// compositions call this when shutdown is signalled, before
    /// draining; the shutdown sequences skip the hook afterwards.
    /// Dispatch is isolated like `emit_listener_ready_once`: a
    /// panicking observer never skips the drain that follows.
    #[must_use]
    pub fn emit_pre_shutdown_once(&self) -> bool {
        self.emit_pre_shutdown_once_with_signal("shutdown")
    }

    /// Emits `PreShutdown` carrying `signal` if it has not fired yet.
    #[must_use]
    pub fn emit_pre_shutdown_once_with_signal(&self, signal: &str) -> bool {
        if self.mark_pre_shutdown() {
            let event = HookEvent::new(LifecycleEvent::PreShutdown).with_signal(signal);
            let report = self.emit_event_isolated(
                &event,
                self.shutdown_timeout_ms(),
                &SystemClock::new(),
            );
            self.merge_into_last_shutdown_report(report);
            true
        } else {
            false
        }
    }

    /// Sets the cooperative per-hook deadline (milliseconds) for isolated dispatch.
    ///
    /// One deadline per hook emission, shared across its observers:
    /// once it passes, observers that have not started are skipped
    /// and recorded as timed out; a synchronous observer already
    /// running is never interrupted. Zero (the default) means no
    /// deadline: observers are only panic-contained. The registry
    /// is shared by `Arc`, so the composition that owns it
    /// configures it before running.
    pub fn set_shutdown_timeout_ms(&self, timeout_ms: u64) {
        self.shutdown_timeout_ms.store(timeout_ms, core::sync::atomic::Ordering::Relaxed);
    }

    /// Returns the configured isolated-dispatch per-hook deadline.
    #[must_use]
    pub fn shutdown_timeout_ms(&self) -> u64 {
        self.shutdown_timeout_ms.load(core::sync::atomic::Ordering::Relaxed)
    }

    /// Returns the accumulated report of contained isolated faults.
    ///
    /// Isolated emissions (including the once-only serving hooks)
    /// and isolated shutdown sequences merge their faults here, so
    /// the report stays complete after `run()` finishes.
    #[must_use]
    pub fn last_shutdown_report(&self) -> Option<IsolationReport> {
        self.last_shutdown_report.lock().ok().and_then(|slot| slot.clone())
    }

 /// Emits the canonical startup sequence.
    pub fn startup(&self) -> Vec<(&'static str, LifecycleEvent)> {
        let mut fired = Vec::new();
        for hook in STARTUP_HOOKS {
            if hook == LifecycleEvent::ListenerReady && !self.mark_listener_ready() {
                continue;
            }
            for id in self.emit(&hook) {
                fired.push((id, hook.clone()));
            }
        }
        fired
    }

 /// Emits the canonical shutdown sequence.
    pub fn shutdown(&self) -> Vec<(&'static str, LifecycleEvent)> {
        let mut fired = Vec::new();
        for hook in SHUTDOWN_HOOKS {
            if hook == LifecycleEvent::PreShutdown && !self.mark_pre_shutdown() {
                continue;
            }
            for id in self.emit(&hook) {
                fired.push((id, hook.clone()));
            }
        }
        fired
    }
}

/// Lifecycle state of a plugin registry.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum PluginState {
 /// No boot has completed yet.
    #[default]
    Ready,
 /// Plugins are configured and registered.
    Booted,
 /// A fatal plugin failure occurred; retrying is terminal.
    Failed,
 /// Plugins were shut down; retrying is terminal.
    Shutdown,
}

/// Immutable view of a configured extension's identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtensionDescriptor {
    /// Stable extension name.
    pub name: &'static str,
    /// Declared extension version.
    pub version: &'static str,
}

/// Registers plugins, boots them in order, and rolls back initialized plugins in reverse.
#[derive(Default)]
pub struct ExtensionCatalog {
    plugins: Vec<Arc<dyn OrionPlugin>>,
    initialized: Vec<usize>,
    state: PluginState,
}

impl core::fmt::Debug for ExtensionCatalog {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ExtensionCatalog")
            .field("plugins", &self.plugins.len())
            .field("initialized", &self.initialized.len())
            .field("state", &self.state)
            .finish()
    }
}

impl ExtensionCatalog {
 /// Creates a registry with no extensions configured.
    pub fn new() -> Self {
        Self::default()
    }

 /// Registers a plugin without initializing it.
 ///
 /// Does not validate duplicate names: registering two plugins
 /// with the same `name()` is accepted here. Use
 /// [`Self::try_add`] when duplicate rejection matters.
    pub fn add(&mut self, plugin: Arc<dyn OrionPlugin>) {
        self.plugins.push(plugin);
    }

 /// Registers a plugin, rejecting a second plugin with the same name.
 ///
 /// # Errors
 ///
 /// Returns [`ExtensionFault::Duplicate`] when a plugin with the same
 /// stable `name()` is already registered.
    pub fn try_add(
        &mut self,
        plugin: Arc<dyn OrionPlugin>,
    ) -> Result<&mut Self, crate::lifecycle::ExtensionFault> {
        if self.plugins.iter().any(|registered| registered.name() == plugin.name()) {
            return Err(crate::lifecycle::ExtensionFault::Duplicate);
        }
        self.plugins.push(plugin);
        Ok(self)
    }

 /// Snapshots the stable name and version of every configured extension.
 #[must_use]
    pub fn plugin_descriptors(&self) -> Vec<ExtensionDescriptor> {
        self.plugins
            .iter()
            .map(|plugin| ExtensionDescriptor { name: plugin.name(), version: plugin.version() })
            .collect()
    }

 /// Configures and registers every plugin, rolling back on fatal failure.
 ///
 /// Duplicate names registered through [`Self::add`] are rejected before any
 /// `configure` call, leaving the catalog in the terminal failed state.
 ///
 /// # Errors
 ///
 /// Returns [`RuntimeError::PluginDuplicate`] on duplicate names,
 /// [`RuntimeError::PluginFatal`] on fatal failure or
 /// [`RuntimeError::ShutdownTriggered`] when the registry is already shut down.
    pub fn boot(&mut self) -> Result<(), RuntimeError> {
        match self.state {
            PluginState::Booted => return Ok(()),
            PluginState::Failed => return Err(RuntimeError::PluginFatal),
            PluginState::Shutdown => return Err(RuntimeError::ShutdownTriggered),
            PluginState::Ready => {}
        }
        let mut names = std::collections::BTreeSet::new();
        if self.plugins.iter().any(|plugin| !names.insert(plugin.name())) {
            self.state = PluginState::Failed;
            return Err(RuntimeError::PluginDuplicate);
        }
        self.initialized.clear();
        for (index, plugin) in self.plugins.iter().enumerate() {
            let configured = match plugin.configure() {
                Ok(()) => true,
                Err(ExtensionFault::Fatal | ExtensionFault::Duplicate) => {
                    self.rollback();
                    self.state = PluginState::Failed;
                    return Err(RuntimeError::PluginFatal);
                }
                Err(ExtensionFault::Degradable) => false,
            };
            if !configured {
                continue;
            }
            match plugin.register() {
                Ok(()) => self.initialized.push(index),
                Err(ExtensionFault::Fatal | ExtensionFault::Duplicate) => {
                    self.rollback();
                    self.state = PluginState::Failed;
                    return Err(RuntimeError::PluginFatal);
                }
                Err(ExtensionFault::Degradable) => {}
            }
        }
        self.state = PluginState::Booted;
        Ok(())
    }

 /// Shuts down initialized plugins in reverse order exactly once.
    pub fn shutdown(&mut self) {
        self.rollback();
    }

    fn rollback(&mut self) {
        if matches!(self.state, PluginState::Shutdown | PluginState::Failed) {
            return;
        }
        while let Some(index) = self.initialized.pop() {
            self.plugins[index].shutdown();
        }
        self.state = PluginState::Shutdown;
    }
}
