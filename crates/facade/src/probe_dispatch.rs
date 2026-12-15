//! Probe-path dispatch for registered-indicator, mux, and Kubernetes probes.

use std::collections::BTreeMap;

use orion_contracts::{CancellationToken, DomainError};

use super::probe_state;

/// Serves registered-indicator probes, mux admin probes, and Kubernetes probes.
pub(crate) async fn dispatch_probe_paths(
    path: &str,
    policies: &crate::route_policies::RoutePolicies,
    cancellation: &CancellationToken,
) -> Option<Result<(u16, Vec<u8>, BTreeMap<String, String>), DomainError>> {
    #[cfg(feature = "resilience")]
    if let Some((status, text)) =
        crate::http_server::evaluate_registered_probe(path, cancellation, &policies.health_probes).await
    {
        return Some(Ok((status, text.into_bytes(), BTreeMap::new())));
    }
    if let Some((status, text)) = crate::mux::ProtocolMux::handle_admin_probe(path, probe_state(cancellation)) {
        return Some(Ok((status, text.as_bytes().to_vec(), BTreeMap::new())));
    }
    let probes = policies.kube_probes.as_ref()?;
    let out = match path {
        "/startupz" => probes.startup_response(),
        "/livez" | "/healthz" => probes.live_response(),
        "/readyz" => probes.ready_response(),
        _ => return None,
    };
    Some(Ok((out.status, out.payload, out.metadata)))
}

/// Returns `true` for probe paths exempt from load shedding.
pub(crate) fn is_probe_path(path: &str) -> bool {
    matches!(
        path,
        "/startupz"
            | "/livez"
            | "/healthz"
            | "/readyz"
            | "/_startup"
            | "/_live"
            | "/_ready"
            | "/_health"
            | "/_ping"
            | "/_liveness"
            | "/_readiness"
    )
}
