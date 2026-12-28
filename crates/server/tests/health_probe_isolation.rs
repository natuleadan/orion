//! Shared health-probe deadline isolation between fast and slow indicators.

#![cfg(feature = "resilience")]

use orion_contracts::{BoxFuture, DomainError, HealthProbe, PoolHealth, PoolHealthState};
use orion_server::http_probe::{liveness_report_indicators, readiness_report_indicators};

struct StubHealth {
    state: PoolHealthState,
    hang: bool,
}

impl HealthProbe for StubHealth {
    fn health(&self) -> BoxFuture<'_, Result<PoolHealth, DomainError>> {
        Box::pin(async move {
            if self.hang {
                core::future::pending::<()>().await;
            }
            Ok(PoolHealth { state: self.state, utilization_pct: 10 })
        })
    }
}

#[tokio::test]
async fn slow_indicator_does_not_hide_fast_outcome_or_block_liveness() {
    let fast = StubHealth { state: PoolHealthState::Healthy, hang: false };
    let slow = StubHealth { state: PoolHealthState::Healthy, hang: true };
    let (ready, report) = readiness_report_indicators(&[("fast", &fast), ("slow", &slow)], 20).await;
    assert_eq!(ready, 503, "slow indicator saturates readiness");
    assert!(report.contains("fast=ok"), "fast outcome survives shared deadline: {report}");
    assert!(report.contains("slow=unavailable"), "slow indicator times out: {report}");
    let (live, live_report) = liveness_report_indicators(&[("fast", &fast)], 20).await;
    assert_eq!(live, 200, "liveness does not depend on readiness indicator");
    assert!(live_report.contains("fast=ok"));
}
