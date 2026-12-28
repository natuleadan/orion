//! `ProbeConfig` aliases and degraded health status for registered indicators.

use std::sync::Arc;

use orion_contracts::{BoxFuture, DomainError, HealthProbe, PoolHealth, PoolHealthState};
use orion_mux::mux::{ProbeConfig, ProbeKind};

use crate::health_probes::RegisteredHealthProbes;
use crate::http_server::evaluate_registered_probe;

#[derive(Debug)]
struct Degraded;

impl HealthProbe for Degraded {
    fn health(&self) -> BoxFuture<'_, Result<PoolHealth, DomainError>> {
        Box::pin(async {
            Ok(PoolHealth {
                state: PoolHealthState::Degraded,
                utilization_pct: 60,
            })
        })
    }
}

#[tokio::test]
async fn registered_probe_aliases_honor_probe_config_and_degraded_status() {
    let probe: Arc<dyn HealthProbe + Send + Sync> = Arc::new(Degraded);
    let indicators = RegisteredHealthProbes(Arc::from([(String::from("degraded"), probe)]));
    let config = ProbeConfig::new()
        .with(ProbeKind::Live, Some("/livez"))
        .with(ProbeKind::Ready, Some("/readyz"))
        .with(ProbeKind::Health, Some("/healthz"));
    let cancel = orion_contracts::CancellationToken::new();
    for path in ["/_health", "/health", "/healthz"] {
        let result = evaluate_registered_probe(path, &cancel, &indicators, 0, Some(&config)).await;
        assert_eq!(result.map(|(code, _)| code), Some(207), "combined degraded health on {path}");
    }
    for path in ["/_ready", "/health/ready", "/readyz"] {
        let result = evaluate_registered_probe(path, &cancel, &indicators, 0, Some(&config)).await;
        assert_eq!(result.map(|(code, _)| code), Some(207), "readiness degraded on {path}");
    }
    for path in ["/_live", "/health/live", "/livez"] {
        let result = evaluate_registered_probe(path, &cancel, &indicators, 0, Some(&config)).await;
        assert!(result.is_some(), "liveness answers on {path}");
    }
    assert!(evaluate_registered_probe("/unknown", &cancel, &indicators, 0, Some(&config)).await.is_none());

    let disabled = ProbeConfig::new().with(ProbeKind::Health, None);
    assert!(
        evaluate_registered_probe("/_health", &cancel, &indicators, 0, Some(&disabled)).await.is_none(),
        "disabled health route must not answer"
    );
    assert!(
        evaluate_registered_probe("/health", &cancel, &indicators, 0, Some(&disabled)).await.is_none(),
        "disabled alias must not answer"
    );
}
