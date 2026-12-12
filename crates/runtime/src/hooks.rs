//! Operative lifecycle hook dispatch and plugin registration with reverse rollback.

use std::sync::Arc;

use crate::error::RuntimeError;
use crate::lifecycle::{LifecycleHook, OrionPlugin, ExtensionFault};

#[path = "hooks/dynamic.rs"]
mod dynamic;
#[path = "hooks/isolation.rs"]
mod isolation;

pub use dynamic::DynamicModuleLoader;
pub use isolation::{HookFailure, HookFault, IsolationReport, SystemClock};

type Observer = Arc<dyn Fn(LifecycleHook) + Send + Sync>;

/// Startup hooks emitted before the server is ready (all but `ListenerReady`).
pub const PRE_READY_STARTUP_HOOKS: [LifecycleHook; 4] = [
    LifecycleHook::OnModuleConfigure,
    LifecycleHook::AsyncModuleInit,
    LifecycleHook::OnModuleInit,
    LifecycleHook::OnApplicationBootstrap,
];

/// Ordered hook sequence used during application startup.
pub const STARTUP_HOOKS: [LifecycleHook; 5] = [
    LifecycleHook::OnModuleConfigure,
    LifecycleHook::AsyncModuleInit,
    LifecycleHook::OnModuleInit,
    LifecycleHook::OnApplicationBootstrap,
    LifecycleHook::ListenerReady,
];

/// Ordered hook sequence used during application shutdown.
pub const SHUTDOWN_HOOKS: [LifecycleHook; 4] = [
    LifecycleHook::BeforeShutdown,
    LifecycleHook::OnModuleDestroy,
    LifecycleHook::OnAppShutdown,
    LifecycleHook::AfterShutdown,
];

/// Canonical order of all 15 lifecycle hooks.
pub const ALL_HOOKS: [LifecycleHook; 15] = [
    LifecycleHook::OnModuleConfigure,
    LifecycleHook::AsyncModuleInit,
    LifecycleHook::OnModuleInit,
    LifecycleHook::OnApplicationBootstrap,
    LifecycleHook::ListenerReady,
    LifecycleHook::OnRequestInit,
    LifecycleHook::OnError,
    LifecycleHook::OnGuardDenied { guard: String::new() },
    LifecycleHook::OnRequestDestroy,
    LifecycleHook::BeforeShutdown,
    LifecycleHook::OnModuleDestroy,
    LifecycleHook::OnAppShutdown,
    LifecycleHook::AfterShutdown,
    LifecycleHook::OnModuleLoad,
    LifecycleHook::OnModuleUnload,
];

/// No-op-by-default observer registry for all 15 lifecycle hooks.
#[derive(Default)]
pub struct HookRegistry {
    observers: Vec<(&'static str, LifecycleHook, Observer)>,
    emissions: core::sync::atomic::AtomicU64,
    server_ready_emitted: core::sync::atomic::AtomicBool,
    before_shutdown_emitted: core::sync::atomic::AtomicBool,
    shutdown_timeout_ms: core::sync::atomic::AtomicU64,
    last_shutdown_report: std::sync::Mutex<Option<IsolationReport>>,
}

impl core::fmt::Debug for HookRegistry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HookRegistry")
            .field("observers", &self.observers.len())
            .field("emissions", &self.emissions.load(core::sync::atomic::Ordering::Relaxed))
            .field("server_ready_emitted", &self.server_ready_emitted.load(core::sync::atomic::Ordering::Relaxed))
            .field("before_shutdown_emitted", &self.before_shutdown_emitted.load(core::sync::atomic::Ordering::Relaxed))
            .field("shutdown_timeout_ms", &self.shutdown_timeout_ms.load(core::sync::atomic::Ordering::Relaxed))
            .field(
                "last_shutdown_report",
                &self.last_shutdown_report.lock().is_ok_and(|slot| slot.is_some()),
            )
            .finish()
    }
}

fn same_hook(subscribed: &LifecycleHook, emitted: &LifecycleHook) -> bool {
    match (subscribed, emitted) {
        (LifecycleHook::OnGuardDenied { .. }, LifecycleHook::OnGuardDenied { .. }) => true,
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
        hook: LifecycleHook,
        observer: impl Fn(LifecycleHook) + Send + Sync + 'static,
    ) {
        self.observers.push((id, hook, Arc::new(observer)));
    }

 /// Emits a hook to its subscribers in registration order and returns their identifiers.
    ///
    /// `OnGuardDenied` matches by discriminant: a subscriber
    /// registered for any guard name observes every guard denial
    /// (the delivered value carries the actual denying guard).
    pub fn emit(&self, hook: &LifecycleHook) -> Vec<&'static str> {
        self.emissions.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        self.observers
            .iter()
            .filter(|(_, subscribed, _)| same_hook(subscribed, hook))
            .map(|(id, _, observer)| {
                observer(hook.clone());
                *id
            })
            .collect()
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
    fn mark_server_ready(&self) -> bool {
        !self.server_ready_emitted.swap(true, core::sync::atomic::Ordering::Relaxed)
    }

    /// Claims the single `BeforeShutdown` emission, returning `true` once.
    fn mark_before_shutdown(&self) -> bool {
        !self.before_shutdown_emitted.swap(true, core::sync::atomic::Ordering::Relaxed)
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
    pub fn emit_server_ready_once(&self) -> bool {
        if self.mark_server_ready() {
            let report = self.emit_isolated(
                &LifecycleHook::ListenerReady,
                self.shutdown_timeout_ms(),
                &SystemClock::new(),
            );
            self.merge_into_last_shutdown_report(report);
            true
        } else {
            false
        }
    }

    /// Emits `BeforeShutdown` if it has not fired yet on this registry.
    ///
    /// Returns `true` when this call claimed the emission. Serving
    /// compositions call this when shutdown is signalled, before
    /// draining; the shutdown sequences skip the hook afterwards.
    /// Dispatch is isolated like `emit_server_ready_once`: a
    /// panicking observer never skips the drain that follows.
    #[must_use]
    pub fn emit_before_shutdown_once(&self) -> bool {
        if self.mark_before_shutdown() {
            let report = self.emit_isolated(
                &LifecycleHook::BeforeShutdown,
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
    pub fn startup(&self) -> Vec<(&'static str, LifecycleHook)> {
        let mut fired = Vec::new();
        for hook in STARTUP_HOOKS {
            if hook == LifecycleHook::ListenerReady && !self.mark_server_ready() {
                continue;
            }
            for id in self.emit(&hook) {
                fired.push((id, hook.clone()));
            }
        }
        fired
    }

 /// Emits the canonical shutdown sequence.
    pub fn shutdown(&self) -> Vec<(&'static str, LifecycleHook)> {
        let mut fired = Vec::new();
        for hook in SHUTDOWN_HOOKS {
            if hook == LifecycleHook::BeforeShutdown && !self.mark_before_shutdown() {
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

/// Registers plugins, boots them in order, and rolls back initialized plugins in reverse.
#[derive(Default)]
pub struct ExtensionDescriptor {
    plugins: Vec<Arc<dyn OrionPlugin>>,
    initialized: Vec<usize>,
    state: PluginState,
}

impl core::fmt::Debug for ExtensionDescriptor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ExtensionDescriptor")
            .field("plugins", &self.plugins.len())
            .field("initialized", &self.initialized.len())
            .field("state", &self.state)
            .finish()
    }
}

impl ExtensionDescriptor {
 /// Creates an empty registry.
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

 /// Returns registered plugin names and versions in registration order.
 #[must_use]
    pub fn inventory(&self) -> Vec<(&'static str, &'static str)> {
        self.plugins.iter().map(|plugin| (plugin.name(), plugin.version())).collect()
    }

 /// Configures and registers every plugin, rolling back on fatal failure.
 ///
 /// # Errors
 ///
 /// Returns [`RuntimeError::PluginFatal`] on fatal failure or
 /// [`RuntimeError::ShutdownTriggered`] when the registry is already shut down.
    pub fn boot(&mut self) -> Result<(), RuntimeError> {
        match self.state {
            PluginState::Booted => return Ok(()),
            PluginState::Failed => return Err(RuntimeError::PluginFatal),
            PluginState::Shutdown => return Err(RuntimeError::ShutdownTriggered),
            PluginState::Ready => {}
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
