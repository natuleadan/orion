//! Opt-in diagnostic boot-order analysis returning a partial graph on failure.

use std::collections::BTreeSet;

use super::ModuleGraph;

/// Classification of a module graph boot failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BootFailureKind {
    /// A dependency cycle prevented topological ordering.
    CycleDetected,
    /// A declared dependency was not registered in the graph.
    MissingDependency,
}

/// Directed edge (`from -> to`) that triggered the boot failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct CulpritEdge {
    /// Dependent module that declared the failing edge.
    pub from: &'static str,
    /// Missing target or cycle-closing dependency.
    pub to: &'static str,
}

/// Snapshot of already-resolved modules and the failing edge when boot ordering fails.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PartialBootGraph {
    /// Modules whose dependencies were completely resolved before failure.
    pub loaded_modules: Vec<&'static str>,
    /// Modules still unresolved when the failure was detected.
    pub pending_modules: Vec<&'static str>,
    /// Failure category.
    pub failure: BootFailureKind,
    /// Edge that triggered the cycle or missing-dependency error.
    pub culprit_edge: CulpritEdge,
    /// Active DFS cycle path when `failure` is [`BootFailureKind::CycleDetected`].
    pub cycle_path: Vec<&'static str>,
}

impl ModuleGraph {
    /// Computes topological boot order or returns a [`PartialBootGraph`] identifying
    /// resolved modules and the exact culprit edge on cycle or missing dependency.
    ///
    /// # Errors
    ///
    /// Returns [`PartialBootGraph`] when a cycle or missing dependency prevents boot.
    pub fn boot_order_diagnostic(&mut self) -> Result<Vec<&'static str>, PartialBootGraph> {
        let mut stack: Vec<&'static str> = Vec::new();
        let mut active: BTreeSet<&'static str> = BTreeSet::new();
        let mut resolved: BTreeSet<&'static str> = BTreeSet::new();
        let mut order: Vec<&'static str> = Vec::new();
        let keys: Vec<&'static str> = self.nodes.keys().copied().collect();
        for key in &keys {
            if let Err((failure, culprit_edge, cycle_path)) =
                self.visit_diagnostic(key, None, &mut stack, &mut active, &mut resolved, &mut order)
            {
                let pending_modules = keys
                    .iter()
                    .copied()
                    .filter(|name| !resolved.contains(name))
                    .collect();
                return Err(PartialBootGraph {
                    loaded_modules: order,
                    pending_modules,
                    failure,
                    culprit_edge,
                    cycle_path,
                });
            }
        }
        self.started.clone_from(&order);
        Ok(order)
    }

    fn visit_diagnostic(
        &self,
        node: &'static str,
        parent: Option<&'static str>,
        stack: &mut Vec<&'static str>,
        active: &mut BTreeSet<&'static str>,
        resolved: &mut BTreeSet<&'static str>,
        order: &mut Vec<&'static str>,
    ) -> Result<(), (BootFailureKind, CulpritEdge, Vec<&'static str>)> {
        if resolved.contains(node) {
            return Ok(());
        }
        if !active.insert(node) {
            let start = stack.iter().position(|entry| *entry == node).unwrap_or(0);
            let mut cycle_path = stack[start..].to_vec();
            cycle_path.push(node);
            return Err((
                BootFailureKind::CycleDetected,
                CulpritEdge { from: parent.unwrap_or(node), to: node },
                cycle_path,
            ));
        }
        let Some(deps) = self.nodes.get(node) else {
            return Err((
                BootFailureKind::MissingDependency,
                CulpritEdge { from: parent.unwrap_or(node), to: node },
                Vec::new(),
            ));
        };
        stack.push(node);
        for &dep in deps {
            self.visit_diagnostic(dep, Some(node), stack, active, resolved, order)?;
        }
        let _ = stack.pop();
        active.remove(node);
        resolved.insert(node);
        order.push(node);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{BootFailureKind, CulpritEdge};
    use crate::lifecycle::ModuleGraph;

    #[test]
    fn reports_loaded_modules_and_culprit_edge_on_cycle() {
        let mut graph = ModuleGraph::new();
        graph.add_module("base", vec![]);
        graph.add_module("alpha", vec!["beta"]);
        graph.add_module("beta", vec!["alpha"]);
        let err = graph.boot_order_diagnostic().expect_err("cycle must fail");
        assert_eq!(err.failure, BootFailureKind::CycleDetected);
        assert_eq!(err.culprit_edge, CulpritEdge { from: "beta", to: "alpha" });
        assert_eq!(err.cycle_path, vec!["alpha", "beta", "alpha"]);
        assert!(err.pending_modules.contains(&"alpha"));
    }

    #[test]
    fn reports_loaded_modules_and_culprit_edge_on_missing_dependency() {
        let mut graph = ModuleGraph::new();
        graph.add_module("a_ready", vec![]);
        graph.add_module("z_broken", vec!["a_ready", "absent_dep"]);
        let err = graph.boot_order_diagnostic().expect_err("missing dep must fail");
        assert_eq!(err.failure, BootFailureKind::MissingDependency);
        assert_eq!(err.culprit_edge, CulpritEdge { from: "z_broken", to: "absent_dep" });
        assert_eq!(err.loaded_modules, vec!["a_ready"]);
        assert_eq!(err.pending_modules, vec!["z_broken"]);
    }
}
