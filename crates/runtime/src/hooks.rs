//! Operative lifecycle hook dispatch and plugin registration with reverse rollback.

use std::sync::Arc;

use crate::error::RuntimeError;
use crate::lifecycle::{LifecycleHook, OrionPlugin, ExtensionFault};

#[path = "hooks/dynamic.rs"]
mod dynamic;
#[path = "hooks/isolation.rs"]
mod isolation;

pub use dynamic::DynamicModuleLoader;
pub use isolation::{HookFailure, HookFault, IsolationReport};

type Observer = Arc<dyn Fn(LifecycleHook) + Send + Sync>;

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
}

impl core::fmt::Debug for HookRegistry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HookRegistry")
            .field("observers", &self.observers.len())
            .field("emissions", &self.emissions.load(core::sync::atomic::Ordering::Relaxed))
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

    /// Total number of `emit` calls against this registry.
    #[must_use]
    pub fn emission_count(&self) -> u64 {
        self.emissions.load(core::sync::atomic::Ordering::Relaxed)
    }

 /// Emits the canonical startup sequence.
    pub fn startup(&self) -> Vec<(&'static str, LifecycleHook)> {
        let mut fired = Vec::new();
        for hook in STARTUP_HOOKS {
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
    pub fn add(&mut self, plugin: Arc<dyn OrionPlugin>) {
        self.plugins.push(plugin);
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
                Err(ExtensionFault::Fatal) => {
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
                Err(ExtensionFault::Fatal) => {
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
