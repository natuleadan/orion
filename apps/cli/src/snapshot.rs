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
                name: String::from("facade"),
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
