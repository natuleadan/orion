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
