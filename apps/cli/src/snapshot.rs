//! Inspection snapshot model and the default operational snapshot.

use crate::{ModuleNode, RouteEntry};

/// Inspection metadata supplied to the CLI runner.
#[derive(Debug, Clone, Default)]
pub struct InspectionSnapshot {
    /// Registered routes.
    pub routes: Vec<RouteEntry>,
    /// Module graph nodes.
    pub modules: Vec<ModuleNode>,
}

/// Diagnostic result when a CLI module snapshot fails topological ordering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotBootDiagnostic {
    /// Modules resolved before the failure.
    pub loaded_modules: Vec<String>,
    /// Modules still pending when the failure occurred.
    pub pending_modules: Vec<String>,
    /// Dependent module that declared the failing edge.
    pub culprit_from: String,
    /// Missing target or cycle-closing module.
    pub culprit_to: String,
    /// Failure classification (`"cycle"` or `"missing_dependency"`).
    pub kind: &'static str,
}

impl InspectionSnapshot {
    /// Computes topological module order or returns the partial graph with culprit edge.
    ///
    /// # Errors
    ///
    /// Returns [`SnapshotBootDiagnostic`] when a cycle or missing dependency exists.
    pub fn diagnose_modules(&self) -> Result<Vec<String>, SnapshotBootDiagnostic> {
        use std::collections::{BTreeMap, BTreeSet};
        let nodes: BTreeMap<&str, &[String]> =
            self.modules.iter().map(|m| (m.name.as_str(), m.deps.as_slice())).collect();
        let mut active = BTreeSet::new();
        let mut resolved = BTreeSet::new();
        let mut order = Vec::new();
        for name in nodes.keys().copied() {
            if let Err((kind, from, to)) =
                visit_snapshot(name, None, &nodes, &mut active, &mut resolved, &mut order)
            {
                let pending_modules = nodes
                    .keys()
                    .copied()
                    .filter(|n| !resolved.contains(*n))
                    .map(String::from)
                    .collect();
                return Err(SnapshotBootDiagnostic {
                    loaded_modules: order,
                    pending_modules,
                    culprit_from: String::from(from),
                    culprit_to: String::from(to),
                    kind,
                });
            }
        }
        Ok(order)
    }
}

fn visit_snapshot<'a>(
    node: &'a str,
    parent: Option<&'a str>,
    nodes: &std::collections::BTreeMap<&'a str, &'a [String]>,
    active: &mut std::collections::BTreeSet<&'a str>,
    resolved: &mut std::collections::BTreeSet<&'a str>,
    order: &mut Vec<String>,
) -> Result<(), (&'static str, &'a str, &'a str)> {
    if resolved.contains(node) {
        return Ok(());
    }
    if !active.insert(node) {
        return Err(("cycle", parent.unwrap_or(node), node));
    }
    let Some(deps) = nodes.get(node) else {
        return Err(("missing_dependency", parent.unwrap_or(node), node));
    };
    for dep in *deps {
        visit_snapshot(dep.as_str(), Some(node), nodes, active, resolved, order)?;
    }
    active.remove(node);
    resolved.insert(node);
    order.push(String::from(node));
    Ok(())
}

/// Returns the default operational [`InspectionSnapshot`] representing Orion's built-in
/// control probes and hexagonal crate topology.
#[must_use]
pub fn default_workspace_snapshot() -> InspectionSnapshot {
    InspectionSnapshot {
        routes: vec![
            RouteEntry { method: String::from("GET"), path: String::from("/_live"), auth_posture: Some(String::from("AllowAnonymous")) },
            RouteEntry { method: String::from("GET"), path: String::from("/_ready"), auth_posture: Some(String::from("AllowAnonymous")) },
            RouteEntry { method: String::from("POST"), path: String::from("/v1/operations"), auth_posture: Some(String::from("Auth")) },
        ],
        modules: vec![
            ModuleNode {
                name: String::from("server"),
                deps: vec![
                    String::from("contracts"),
                    String::from("runtime"),
                    String::from("security"),
                ],
            },
            ModuleNode {
                name: String::from("runtime"),
                deps: vec![String::from("contracts"), String::from("resilience")],
            },
            ModuleNode {
                name: String::from("contracts"),
                deps: vec![],
            },
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::default_workspace_snapshot;

    #[test]
    fn default_snapshot_tracks_server_crate_and_builtin_probes() {
        let snap = default_workspace_snapshot();
        assert!(snap.modules.iter().any(|m| m.name == "server"), "server crate present");
        assert!(!snap.modules.iter().any(|m| m.name == "facade"), "legacy crate name absent");
        assert!(snap.routes.iter().any(|r| r.method == "GET" && r.path == "/_live"));
        assert!(snap.routes.iter().any(|r| r.method == "GET" && r.path == "/_ready"));
    }
}
