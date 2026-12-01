//! Administrative health probe rendering for the HTTP server.

use orion_contracts::{HealthProbe, PoolHealthState};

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
