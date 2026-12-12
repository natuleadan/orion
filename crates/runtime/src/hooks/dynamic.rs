//! Single-shot dynamic module load and unload hook emission.

use std::collections::BTreeSet;

use crate::error::RuntimeError;
use crate::lifecycle::{LifecycleEvent, ModuleGraph};

use super::{HookEvent, HookRegistry};

/// Tracks lazy modules that have already fired their load hook.
#[derive(Debug)]
pub struct DynamicModuleLoader {
    graph: ModuleGraph,
    loaded: BTreeSet<&'static str>,
}

impl DynamicModuleLoader {
    /// Wraps a module graph that owns lazily imported modules.
    #[must_use]
    pub fn new(graph: ModuleGraph) -> Self {
        Self {
            graph,
            loaded: BTreeSet::new(),
        }
    }

    /// Activates a lazy module and emits `ModuleLoaded` exactly once.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::ProviderNotFound`] if the module was never imported lazily.
    pub fn load_once(
        &mut self,
        name: &'static str,
        hooks: &HookRegistry,
    ) -> Result<bool, RuntimeError> {
        if self.loaded.contains(name) {
            return Ok(false);
        }
        self.graph.activate_lazy(name)?;
        self.loaded.insert(name);
        hooks.emit_event(&HookEvent::new(LifecycleEvent::ModuleLoaded).with_module(name));
        Ok(true)
    }

    /// Deactivates a loaded module and emits `ModuleUnloaded` exactly once.
    pub fn unload_once(&mut self, name: &'static str, hooks: &HookRegistry) -> bool {
        if !self.loaded.remove(name) {
            return false;
        }
        self.graph.deactivate_lazy(name);
        hooks.emit_event(&HookEvent::new(LifecycleEvent::ModuleUnloaded).with_module(name));
        true
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;
    use std::sync::atomic::Ordering;

    use super::*;

    #[test]
    fn lazy_load_and_unload_hooks_fire_once() {
        let mut graph = ModuleGraph::new();
        graph.declare_deferred("plugin", Vec::new());
        let mut hooks = HookRegistry::new();
        let fired = Arc::new(AtomicUsize::new(0));
        let on_load = Arc::clone(&fired);
        hooks.subscribe("load", LifecycleEvent::ModuleLoaded, move |_| {
            on_load.fetch_add(1, Ordering::SeqCst);
        });
        let on_unload = Arc::clone(&fired);
        hooks.subscribe("unload", LifecycleEvent::ModuleUnloaded, move |_| {
            on_unload.fetch_add(1, Ordering::SeqCst);
        });
        let mut loader = DynamicModuleLoader::new(graph);
        assert!(loader.load_once("plugin", &hooks).expect("first load"));
        assert!(!loader.load_once("plugin", &hooks).expect("repeated load"));
        assert!(loader.unload_once("plugin", &hooks));
        assert!(!loader.unload_once("plugin", &hooks));
        assert_eq!(fired.load(Ordering::SeqCst), 2, "one load and one unload hook");
        assert!(loader.load_once("plugin", &hooks).expect("reload after unload"));
        assert_eq!(fired.load(Ordering::SeqCst), 3, "reload emits one more load hook");
    }
}
