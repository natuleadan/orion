//! Verifies that background periodic tasks wake promptly on cancellation.

#![cfg(feature = "resilience")]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use orion_contracts::observe::{ExportOutcome, FinishedSpan, SpanExporter, TraceState};
use orion_contracts::{CancellationToken, DomainError, SampleRate};
use orion_server::server_span::SpanRuntime;

struct CountingExporter {
    flushes: Arc<AtomicUsize>,
}

impl SpanExporter for CountingExporter {
    fn export(
        &self,
        _spans: &[FinishedSpan],
        _state: Option<&TraceState<'_>>,
    ) -> Result<ExportOutcome, DomainError> {
        Ok(ExportOutcome::Accepted)
    }

    fn flush(&self) -> Result<(), DomainError> {
        self.flushes.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

#[tokio::test]
async fn periodic_span_flush_exits_promptly_on_cancellation_and_flushes() {
    let flushes = Arc::new(AtomicUsize::new(0));
    let sample_rate = SampleRate::new(SampleRate::MAX).expect("valid sample rate");
    let runtime = SpanRuntime::new(
        Arc::new(CountingExporter { flushes: Arc::clone(&flushes) }),
        sample_rate,
    );
    let cancel = CancellationToken::new();

    let handle = runtime.spawn_periodic_flush(Duration::from_secs(60), cancel.clone());
    tokio::task::yield_now().await;

    let started = Instant::now();
    cancel.cancel();
    handle.await.expect("flush task must exit cleanly");

    assert!(
        started.elapsed() < Duration::from_secs(1),
        "periodic flush must wake immediately on cancellation instead of waiting 60s"
    );
    assert_eq!(flushes.load(Ordering::SeqCst), 1, "final flush must run before exit");
}
