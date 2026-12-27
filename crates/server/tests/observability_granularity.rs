#![cfg(feature = "resilience")]
#![allow(missing_docs, reason = "integration test")]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use orion_contracts::observe::{ExportOutcome, FinishedSpan, SpanExporter, TraceState};
use orion_contracts::{
    BoundedSummary, CancellationToken, DomainError, HealthProbe as _, HealthVerdict,
    PoolHealthState, SampleRate, TraceContext,
};
use orion_server::observability::CgroupMemoryIndicator;
use orion_server::{SpanRuntime, user_span};

#[derive(Default)]
struct CountingExporter {
    batches: Mutex<Vec<Vec<FinishedSpan>>>,
}

impl CountingExporter {
    fn total_spans(&self) -> usize {
        self.batches
            .lock()
            .expect("batch lock")
            .iter()
            .map(Vec::len)
            .sum()
    }
}

impl SpanExporter for CountingExporter {
    fn export(
        &self,
        spans: &[FinishedSpan],
        _trace_state: Option<&TraceState<'_>>,
    ) -> Result<ExportOutcome, DomainError> {
        if !spans.is_empty() {
            let mut guard = self.batches.lock().map_err(|_err| {
                DomainError::new(orion_contracts::ErrorKind::Internal, "LOCK", "batch lock poisoned")
            })?;
            guard.push(spans.to_vec());
        }
        Ok(ExportOutcome::Accepted)
    }

    fn flush(&self) -> Result<(), DomainError> {
        Ok(())
    }

    fn shutdown(&self) -> Result<(), DomainError> {
        Ok(())
    }
}

#[test]
fn bounded_summary_computes_o1_quantiles_and_prometheus_text() {
    let mut summary = BoundedSummary::new();
    for value in [5_u64, 15, 30, 80, 120] {
        summary.observe(value);
    }
    assert_eq!(summary.count(), 5);
    assert_eq!(summary.sum(), 250);
    assert_eq!(summary.quantile_permille(500), Some(50));
    assert_eq!(summary.quantile_permille(950), Some(250));
    let rendered = summary.render_prometheus("orion_test_latency_ms", "route=\"/ping\"");
    assert!(rendered.contains("orion_test_latency_ms_bucket{route=\"/ping\",le=\"250\"} 5\n"));
    assert!(rendered.contains("orion_test_latency_ms_count{route=\"/ping\"} 5\n"));
}

#[tokio::test]
async fn span_runtime_periodic_flush_exports_pre_shutdown() {
    let exporter = Arc::new(CountingExporter::default());
    let exporter_dyn: Arc<dyn SpanExporter + Send + Sync> = Arc::<CountingExporter>::clone(&exporter);
    let runtime = SpanRuntime::new_batched(
        exporter_dyn,
        SampleRate::new(SampleRate::MAX).expect("valid rate"),
    );
    let cancel = CancellationToken::new();
    let handle = runtime.spawn_periodic_flush(Duration::from_millis(15), cancel.clone());

    let parent = TraceContext { trace_id: [3; 16], span_id: [4; 8] };
    orion_server::export_user_span(&runtime, user_span(&parent, "periodic.work", 1, 2, 200, 11));

    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(exporter.total_spans(), 1, "periodic flush exported buffered span before cancel");

    cancel.cancel();
    handle.await.expect("periodic flush task exits cleanly");
}

#[tokio::test]
async fn cgroup_memory_indicator_reports_real_pressure_above_threshold() {
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let limit_path = std::env::temp_dir().join(format!("orion-cg-lim-{}-{unique}", std::process::id()));
    let curr_path = std::env::temp_dir().join(format!("orion-cg-cur-{}-{unique}", std::process::id()));
    std::fs::write(&limit_path, "1000\n").expect("write limit");
    std::fs::write(&curr_path, "920\n").expect("write current");

    let indicator = CgroupMemoryIndicator::new(&limit_path).with_current_path(&curr_path, 90);
    let health = indicator.health().await.expect("health");
    assert_eq!(health.utilization_pct, 92);
    assert_eq!(health.state, PoolHealthState::Saturated);
    assert_eq!(indicator.readiness_verdict().await.expect("readiness"), HealthVerdict::Degraded);

    std::fs::write(&curr_path, "400\n").expect("write low usage");
    let low_health = indicator.health().await.expect("health");
    assert_eq!(low_health.utilization_pct, 40);
    assert_eq!(low_health.state, PoolHealthState::Healthy);
    assert_eq!(indicator.readiness_verdict().await.expect("readiness"), HealthVerdict::Ok);

    let _ = std::fs::remove_file(&limit_path);
    let _ = std::fs::remove_file(&curr_path);
}

#[test]
fn bounded_summary_handles_empty_and_out_of_range_quantiles() {
    let mut empty = BoundedSummary::new();
    assert_eq!(empty.quantile_permille(500), None);
    empty.observe(15_000);
    assert_eq!(empty.quantile_permille(1_000), Some(10_000));
    assert_eq!(empty.quantile_permille(1_001), None);
}
