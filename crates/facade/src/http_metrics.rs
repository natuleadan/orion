//! Administrative health probe and Prometheus exposition rendering for the HTTP server.

use orion_contracts::{HealthProbe, PoolHealthState};

/// Renders the process-wide RED counters in Prometheus text format,
/// including the bounded status-class family.
pub(crate) fn prometheus_body() -> (u16, Vec<u8>) {
    let snapshot = orion_contracts::red_snapshot();
    let classes = orion_contracts::status_class_snapshot();
    let text = orion_contracts::render_prometheus_text_with_status_classes(&snapshot, &classes);
    (200, text.into_bytes())
}

pub(crate) async fn metrics_body(health: &crate::admission::ProviderVitals) -> (u16, Vec<u8>) {
    match health.health().await {
        Ok(snapshot) => {
            let state = match snapshot.state {
                PoolHealthState::Healthy => "healthy",
                PoolHealthState::Degraded => "degraded",
                PoolHealthState::Saturated => "saturated",
                _ => "unknown",
            };
            (
                200,
                format!(
                    "{{\"state\":\"{state}\",\"utilization_pct\":{},\"errors\":{}}}",
                    snapshot.utilization_pct,
                    health.recorded_failures()
                )
                .into_bytes(),
            )
        }
        Err(_) => (503, b"{\"error\":\"health unavailable\"}".to_vec()),
    }
}
