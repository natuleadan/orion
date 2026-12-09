//! Parallel startup waves and reverse rollback for the module graph.

use std::collections::BTreeMap;

use crate::error::RuntimeError;
use crate::parallel::ParallelExecutor;

use super::ModuleGraph;

impl ModuleGraph {
    /// Computes topological startup waves: each module starts after its dependencies.
    #[must_use]
    pub fn boot_waves(&self) -> Vec<Vec<&'static str>> {
        let mut levels: BTreeMap<&'static str, usize> = BTreeMap::new();
        let mut remaining: Vec<&'static str> = self.nodes.keys().copied().collect();
        while !remaining.is_empty() {
            let (mut progressed, mut next) = (false, Vec::new());
            for &node in &remaining {
                let deps = self.nodes.get(node).map_or(&[][..], Vec::as_slice);
                if deps.iter().all(|dep| levels.contains_key(dep)) {
                    let level = deps
                        .iter()
                        .filter_map(|dep| levels.get(dep).copied())
                        .max()
                        .map_or(0, |max| max.saturating_add(1));
                    levels.insert(node, level);
                    progressed = true;
                } else {
                    next.push(node);
                }
            }
            if !progressed {
                break;
            }
            remaining = next;
        }
        let max = levels.values().copied().max().unwrap_or(0);
        let mut waves = vec![Vec::new(); max.saturating_add(1)];
        for (node, level) in levels {
            if let Some(wave) = waves.get_mut(level) {
                wave.push(node);
            }
        }
        waves.into_iter().filter(|wave| !wave.is_empty()).collect()
    }

    /// Boots modules in waves, rolling back `ModuleTeardown` on failure.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::DiCycleDetected`] on a cycle, or the init failure.
    pub fn boot_parallel<F, G>(
        &mut self,
        executor: &ParallelExecutor,
        on_init: F,
        on_destroy: G,
    ) -> Result<Vec<Vec<&'static str>>, RuntimeError>
    where
        F: Fn(&'static str) -> Result<(), RuntimeError> + Sync,
        G: Fn(&'static str) + Sync,
    {
        self.boot_order()?;
        let waves = self.boot_waves();
        let mut started: Vec<&'static str> = Vec::new();
        for wave in &waves {
            let results: Vec<_> = executor
                .run_waves(vec![wave.clone()], &on_init)
                .into_iter()
                .flatten()
                .collect();
            if let Some(Err(err)) = results.iter().find(|result| result.is_err()) {
                let failure = err.clone();
                for (module, result) in wave.iter().zip(results) {
                    if result.is_ok() {
                        on_destroy(module);
                    }
                }
                for module in started.iter().rev() {
                    on_destroy(module);
                }
                self.started.clear();
                return Err(failure);
            }
            started.extend(wave.iter().copied());
        }
        self.started = started;
        Ok(waves)
    }
}
