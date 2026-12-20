use super::*;
use crate::health_probes::RegisteredHealthProbes;
use crate::probe_state::KubeProbeState;
use std::collections::BTreeMap;
use std::sync::Arc;

#[derive(Debug)]
struct VerdictIndicator(orion_contracts::HealthVerdict);

impl orion_contracts::HealthProbe for VerdictIndicator {
    fn health(&self) -> orion_contracts::BoxFuture<'_, Result<orion_contracts::PoolHealth, orion_contracts::DomainError>> {
        let verdict = self.0;
        Box::pin(async move {
            Ok(match verdict {
                orion_contracts::HealthVerdict::Ok => orion_contracts::PoolHealth { state: orion_contracts::PoolHealthState::Healthy, utilization_pct: 1 },
                orion_contracts::HealthVerdict::Degraded => orion_contracts::PoolHealth { state: orion_contracts::PoolHealthState::Saturated, utilization_pct: 99 },
                _ => orion_contracts::PoolHealth { state: orion_contracts::PoolHealthState::Saturated, utilization_pct: 100 },
            })
        })
    }

    fn readiness_verdict(&self) -> orion_contracts::BoxFuture<'_, Result<orion_contracts::HealthVerdict, orion_contracts::DomainError>> {
        let verdict = self.0;
        Box::pin(async move { Ok(verdict) })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Start {
    Started,
    NotStarted,
}

fn policies_with(verdict: orion_contracts::HealthVerdict, start: Start) -> (crate::route_policies::RoutePolicies, Arc<KubeProbeState>) {
    let kube = Arc::new(KubeProbeState::new());
    if start == Start::Started {
        kube.mark_started();
    }
    let indicator: Arc<dyn orion_contracts::HealthProbe + Send + Sync> =
        Arc::new(VerdictIndicator(verdict));
    let policies = crate::route_policies::RoutePolicies {
        kube_probes: Some(Arc::clone(&kube)),
        health_probes: RegisteredHealthProbes(Arc::from([(
            String::from("db"),
            indicator,
        )])),
        ..crate::route_policies::RoutePolicies::default()
    };
    (policies, kube)
}

#[tokio::test]
async fn readyz_combines_static_gate_with_indicator_aggregation() {
    let cancellation = orion_contracts::CancellationToken::new();
    // Not started + healthy indicators ⇒ static gate wins with 503.
    let (policies, _kube) = policies_with(orion_contracts::HealthVerdict::Ok, Start::NotStarted);
    let out = dispatch_probe_paths("/readyz", &policies, &cancellation).await.expect("readyz answered");
    let (status, _, _) = out.expect("readyz result");
    assert_eq!(status, 503, "static gate must win before indicators");
    // Started + healthy indicators ⇒ 200 from aggregation.
    let (policies, _kube) = policies_with(orion_contracts::HealthVerdict::Ok, Start::Started);
    let out = dispatch_probe_paths("/readyz", &policies, &cancellation).await.expect("readyz answered");
    assert_eq!(out.expect("result").0, 200);
    // Started + degraded indicator ⇒ 207.
    let (policies, _kube) = policies_with(orion_contracts::HealthVerdict::Degraded, Start::Started);
    let out = dispatch_probe_paths("/readyz", &policies, &cancellation).await.expect("readyz answered");
    assert_eq!(out.expect("result").0, 207);
}

#[test]
fn fast_path_skips_readyz_when_indicators_registered() {
    let (policies, _kube) = policies_with(orion_contracts::HealthVerdict::Ok, Start::Started);
    let readyz = HttpRequest {
        method: String::from("GET"),
        path: String::from("/readyz"),
        headers: BTreeMap::new(),
        body: Vec::new(),
        is_http2: false,
    };
    assert!(fast_get_probe_response(&readyz, &policies).is_none(), "readyz must take the full path with indicators");
    let livez = HttpRequest { path: String::from("/livez"), ..readyz };
    assert!(fast_get_probe_response(&livez, &policies).is_some(), "livez stays on the fast path");
}
