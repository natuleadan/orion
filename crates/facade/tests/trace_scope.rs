#![cfg(feature = "resilience")]
#![allow(missing_docs, reason = "integration test")]

use std::sync::{Arc, Mutex};

use orion_contracts::observe::{ExportOutcome, FinishedSpan, SpanExporter, TraceState};
use orion_contracts::{DomainError, LogLevel, LogSink, TraceContext};
use orion_facade::{
    AppLogger, SpanRuntime, current_ambient_request_id, current_ambient_trace,
    with_ambient_trace, with_user_span, with_user_span_async,
};
use orion_security::log::LogValue;

#[derive(Default)]
struct CollectLogSink {
    lines: Mutex<Vec<String>>,
}

impl CollectLogSink {
    fn snapshot(&self) -> Vec<String> {
        self.lines.lock().expect("log lock").clone()
    }
}

impl LogSink for CollectLogSink {
    fn emit(&self, line: &str) {
        self.lines.lock().expect("log lock").push(String::from(line));
    }
}

#[derive(Default)]
struct CollectSpanExporter {
    spans: Mutex<Vec<FinishedSpan>>,
}

impl CollectSpanExporter {
    fn snapshot(&self) -> Vec<FinishedSpan> {
        self.spans.lock().expect("span lock").clone()
    }
}

impl SpanExporter for CollectSpanExporter {
    fn export(
        &self,
        spans: &[FinishedSpan],
        _trace_state: Option<&TraceState<'_>>,
    ) -> Result<ExportOutcome, DomainError> {
        let mut guard = self.spans.lock().map_err(|_err| {
            DomainError::new(orion_contracts::ErrorKind::Internal, "LOCK", "span lock poisoned")
        })?;
        guard.extend_from_slice(spans);
        Ok(ExportOutcome::Accepted)
    }

    fn flush(&self) -> Result<(), DomainError> {
        Ok(())
    }

    fn shutdown(&self) -> Result<(), DomainError> {
        Ok(())
    }
}

#[tokio::test]
async fn ambient_trace_correlates_logs_and_respects_explicit_overrides() {
    let sink = Arc::new(CollectLogSink::default());
    let log_sink: Arc<dyn LogSink> = Arc::<CollectLogSink>::clone(&sink);
    let logger = AppLogger::new(log_sink, LogLevel::Info);

    assert!(current_ambient_trace().is_none());
    assert!(current_ambient_request_id().is_none());
    logger.info("outside", &[("k", LogValue::Text(String::from("v")))]);

    let ambient_trace = TraceContext { trace_id: [0x1a; 16], span_id: [0x2b; 8] };
    let explicit_trace = TraceContext { trace_id: [0x9c; 16], span_id: [0x8d; 8] };

    with_ambient_trace(ambient_trace, Some(String::from("req-ambient")), async {
        assert_eq!(current_ambient_trace(), Some(ambient_trace));
        assert_eq!(current_ambient_request_id().as_deref(), Some("req-ambient"));

        logger.info("inside-ambient", &[]);
        logger
            .with_trace(explicit_trace)
            .with_request_id("req-explicit")
            .info("inside-explicit", &[]);
    })
    .await;

    assert!(current_ambient_trace().is_none());

    let lines = sink.snapshot();
    assert_eq!(lines.len(), 3);
    assert!(lines[0].contains("trace_id= "), "outside scope has empty trace_id: {}", lines[0]);
    assert!(
        lines[1].contains("trace_id=1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a"),
        "ambient trace_id attached: {}",
        lines[1]
    );
    assert!(
        lines[1].contains("span_id=2b2b2b2b2b2b2b2b"),
        "ambient span_id attached: {}",
        lines[1]
    );
    assert!(
        lines[1].contains("request_id=req-ambient"),
        "ambient request_id attached: {}",
        lines[1]
    );
    assert!(
        lines[2].contains("trace_id=9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c"),
        "explicit trace overrides ambient: {}",
        lines[2]
    );
    assert!(
        lines[2].contains("request_id=req-explicit"),
        "explicit request_id overrides ambient: {}",
        lines[2]
    );
}

#[test]
fn with_user_span_exports_status_500_when_closure_panics() {
    let exporter = Arc::new(CollectSpanExporter::default());
    let span_exporter: Arc<dyn SpanExporter + Send + Sync> = Arc::<CollectSpanExporter>::clone(&exporter);
    let runtime = SpanRuntime::all(span_exporter);
    let parent = TraceContext { trace_id: [7; 16], span_id: [8; 8] };

    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        with_user_span::<()>(&runtime, &parent, "user.sync_panic", 41, || {
            panic!("simulated sync panic");
        });
    }));
    assert!(outcome.is_err());

    let spans = exporter.snapshot();
    assert_eq!(spans.len(), 1);
    assert_eq!(spans[0].name, "user.sync_panic");
    assert_eq!(spans[0].status, 500);
}

#[tokio::test]
async fn with_user_span_async_exports_status_500_when_future_panics() {
    let exporter = Arc::new(CollectSpanExporter::default());
    let span_exporter: Arc<dyn SpanExporter + Send + Sync> = Arc::<CollectSpanExporter>::clone(&exporter);
    let runtime = SpanRuntime::all(span_exporter);
    let parent = TraceContext { trace_id: [9; 16], span_id: [10; 8] };

    let handle = tokio::spawn({
        let runtime = runtime.clone();
        async move {
            with_user_span_async::<()>(&runtime, &parent, "user.async_panic", 42, async {
                panic!("simulated async panic");
            })
            .await;
        }
    });
    let join_err = handle.await.expect_err("task should panic");
    assert!(join_err.is_panic());

    let spans = exporter.snapshot();
    assert_eq!(spans.len(), 1);
    assert_eq!(spans[0].name, "user.async_panic");
    assert_eq!(spans[0].status, 500);
}

#[tokio::test]
async fn with_user_span_async_exports_status_500_when_future_is_cancelled() {
    let exporter = Arc::new(CollectSpanExporter::default());
    let span_exporter: Arc<dyn SpanExporter + Send + Sync> =
        Arc::<CollectSpanExporter>::clone(&exporter);
    let runtime = SpanRuntime::all(span_exporter);
    let parent = TraceContext { trace_id: [11; 16], span_id: [12; 8] };

    {
        let mut fut = std::pin::pin!(with_user_span_async::<()>(
            &runtime,
            &parent,
            "user.async_cancel",
            43,
            async { std::future::pending::<((), u16)>().await },
        ));
        let _ = tokio::time::timeout(std::time::Duration::from_millis(5), &mut fut).await;
    }

    let spans = exporter.snapshot();
    assert_eq!(spans.len(), 1);
    assert_eq!(spans[0].name, "user.async_cancel");
    assert_eq!(spans[0].status, 500);
}
