//! Observability: tracing, metrics, span export, access logs, and plugin snapshots.

use orion_auth::{AsymmetricSignatureVerifier, SignatureVerifier};
use orion_contracts::{DomainError, ErrorKind, SampleRate, ShardedRedMetrics, StatusClass, TraceContext, UNMATCHED_TOTAL, UnmatchedCounter, TraceContext as SpanTraceContext, AccessLogMode};
use orion_runtime::{OrionPlugin, ExtensionFault, ExtensionDescriptor};
use orion_contracts::observe::{ExportOutcome, FinishedSpan, SpanExporter, TraceState, DurationBuckets, FlushOutcome, PushOutcome, SpanBatchChannel, SPAN_CHANNEL_CAPACITY, SPAN_CHANNEL_DROPPED_TOTAL};
use orion_security::log::redact_pii;
use orion_transport_rest::https_redirect_location;
use std::sync::Arc;

struct Sink;

impl SpanExporter for Sink { fn export(&self, spans: &[FinishedSpan], state: Option<&TraceState<'_>>) -> Result<ExportOutcome, DomainError> { if spans.len() != 1 || state.and_then(|s| s.get("vendor")) != Some("v1") { return Err(DomainError::new(ErrorKind::InvalidInput, "SINK_BATCH", "unexpected batch")); } Ok(ExportOutcome::Accepted) } }

#[derive(Debug)] struct AcceptingSink;

impl SpanExporter for AcceptingSink {
    fn export(&self, spans: &[FinishedSpan], _: Option<&TraceState<'_>>) -> Result<ExportOutcome, DomainError> {
        if spans.is_empty() { return Err(DomainError::new(ErrorKind::InvalidInput, "EMPTY_BATCH", "no spans")); } Ok(ExportOutcome::Accepted)
    } }

#[derive(Debug)] struct RejectingSink;

impl SpanExporter for RejectingSink {
    fn export(&self, _: &[FinishedSpan], _: Option<&TraceState<'_>>) -> Result<ExportOutcome, DomainError> { Ok(ExportOutcome::Rejected) } }

#[derive(Debug)] struct DemoPlugin;

impl OrionPlugin for DemoPlugin { fn name(&self) -> &'static str { "demo" } fn configure(&self) -> Result<(), ExtensionFault> { Ok(()) } fn register(&self) -> Result<(), ExtensionFault> { Ok(()) } fn shutdown(&self) {} }

struct External;

impl orion_auth::AsymmetricSignatureVerifier for External {
    fn verify_asymmetric(&self, _: &str, _: &[u8], sig: &[u8]) -> Result<(), orion_auth::AccessFailure> {
        if sig == b"ok" { Ok(()) } else { Err(orion_auth::AccessFailure::SignatureMismatch) }
    }
}

#[test]
fn m2m_signature_verifier() {
    let mut verifier = SignatureVerifier::new(b"active".to_vec(), 30).with_previous_secret(b"rotating".to_vec(), 100);
    let sig = verifier.sign(100, "nonce-1", b"payload"); assert!(verifier.verify(100, "nonce-1", b"payload", &sig, 110).is_ok(), "fresh signature");
    assert!(verifier.verify(100, "nonce-1", b"payload", &sig, 111).is_err(), "replay rejected");
    let old = SignatureVerifier::new(b"rotating".to_vec(), 30).sign(100, "nonce-2", b"payload");
    assert!(verifier.verify(100, "nonce-2", b"payload", &old, 90).is_ok(), "rotation grace");
    assert!(verifier.verify(1, "nonce-3", b"payload", &sig, 100).is_err(), "time skew rejected"); assert!(verifier.verify(100, "nonce-4", b"payload", &sig, 100).is_err(), "bad signature");
    assert!(External.verify_asymmetric("kid", b"payload", b"ok").is_ok(), "asymmetric accept"); assert!(External.verify_asymmetric("kid", b"payload", b"bad").is_err(), "asymmetric reject");
}

#[test]
fn tracestate_exporter_and_log_redaction() {
    let parent = TraceContext::parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").expect("parent");
    let state = TraceContext::parse_tracestate("vendor=v1,other=x").expect("tracestate");
    assert_eq!(state.len(), 2); assert_eq!(state.get("vendor"), Some("v1"));
    assert!(TraceContext::parse_tracestate("vendor=v1,vendor=v2").is_none());
    let spans = [FinishedSpan { context: parent, duration_ms: 7, status: 200 }];
    assert_eq!(Sink.export(&spans, Some(&state)).expect("export"), ExportOutcome::Accepted);
    let safe = redact_pii("mail user@example.com Bearer abc123 call 5551234567");
    assert!(!safe.contains("user@example.com") && !safe.contains("abc123") && !safe.contains("5551234567")); }

#[test]
fn sharded_red_metrics_and_sample_rate() {
    let metrics = ShardedRedMetrics::new();
    assert_eq!(metrics.record_on(0, 200, 3), StatusClass::Success); assert_eq!(metrics.record_on(7, 503, 7), StatusClass::ServerError);
    let total = metrics.snapshot_total(); assert_eq!((total.requests, total.errors, total.duration_ms), (2, 1, 10));
    assert_eq!(UNMATCHED_TOTAL, "orion_unmatched_total"); assert_eq!(UnmatchedCounter::new().record(), 1);
    assert_eq!(SampleRate::new(500_000).expect("rate").parts_per_million(), 500_000); }

#[test]
fn red_metrics_count_status_classes_without_panics() {
    use orion_contracts::{record_red, red_snapshot, StatusClass};
    assert_eq!(StatusClass::from_status(201), StatusClass::Success);
    assert_eq!(StatusClass::from_status(503), StatusClass::ServerError);
    let before = red_snapshot();
    assert_eq!(record_red(201, 5), StatusClass::Success);
    assert_eq!(record_red(503, 7), StatusClass::ServerError);
    let after = red_snapshot();
    assert!(after.requests >= before.requests + 2, "two requests counted");
    assert!(after.errors > before.errors, "server error counted once");
    assert!(after.duration_ms >= before.duration_ms + 12, "duration accumulated");
}

#[test] fn duration_buckets_are_validated_at_startup() {
    assert_eq!(DurationBuckets::new(&[]).expect_err("empty").code(), "buckets_empty", "empty rejected");
    assert_eq!(DurationBuckets::new(&[10, 5]).expect_err("unordered").code(), "buckets_unordered", "descending rejected");
    assert_eq!(DurationBuckets::new(&[5, 5]).expect_err("duplicate").code(), "buckets_unordered", "duplicate rejected");
    assert_eq!(DurationBuckets::new(&[0]).expect_err("zero").code(), "buckets_invalid", "zero rejected");
    assert_eq!(DurationBuckets::new(&[1, 2, 3, 4, 5, 6, 7, 8, 9]).expect_err("cardinality").code(), "buckets_cardinality", "cap enforced"); let b = DurationBuckets::new(&[5, 10, 50]).expect("valid");
    assert_eq!((b.bucket_for(7), b.bucket_for(51)), (Some(1), None), "bucket lookup exact");
    assert_eq!(orion_contracts::observe::ShardedRedMetrics::from_buckets(&[5, 10]).expect("metrics").record_on(0, 200, 3), StatusClass::Success, "2xx class counted"); }

#[test] fn span_channel_drops_excess_and_counts_sink_failures() {
    let mut ch = SpanBatchChannel::new(); assert_eq!(ch.capacity(), SPAN_CHANNEL_CAPACITY, "fixed capacity");
    let span = |n: u8| FinishedSpan { context: SpanTraceContext { trace_id: [n; 16], span_id: [n; 8] }, duration_ms: u64::from(n), status: 200 };
    for i in 0..SPAN_CHANNEL_CAPACITY { let n = u8::try_from(i).expect("fits u8"); assert_eq!(ch.try_push(span(n)), PushOutcome::Accepted, "within capacity"); }
    assert_eq!(ch.try_push(span(99)), PushOutcome::Dropped, "over capacity dropped"); assert_eq!(ch.dropped(), 1, "drop counted");
    assert_eq!(SPAN_CHANNEL_DROPPED_TOTAL, "orion_span_channel_dropped_total", "stable metric");
    assert_eq!(ch.flush_to(&AcceptingSink, None), Ok(FlushOutcome::Exported { count: SPAN_CHANNEL_CAPACITY }), "batch exported"); assert!(ch.is_empty(), "buffer cleared after export"); let _ = ch.try_push(span(7));
    assert_eq!(ch.flush_to(&RejectingSink, None), Ok(FlushOutcome::Dropped { count: 1 }), "rejection drops");
    assert_eq!(ch.dropped(), 2, "sink failure counted"); }

#[test] fn https_redirect_308_and_sample_rate() {
 assert_eq!(https_redirect_location("example.com", "/a?b=1"), "https://example.com/a?b=1", "https location built"); assert_eq!(https_redirect_location("evil@host", "/"), "https://invalid/", "userinfo rejected");
 assert!(SampleRate::new(SampleRate::MAX + 1).is_none(), "rate above million rejected"); let rate = SampleRate::new(500_000).expect("half sample"); assert!(rate.should_sample(1) && !rate.should_sample(999_999), "deterministic sampling");
}

#[test] fn access_log_mode_and_trace_context() {
 assert!(!AccessLogMode::Skip2xx.should_log(204) && AccessLogMode::Skip2xx.should_log(500), "2xx skipped"); assert!(AccessLogMode::All.should_log(204), "all logs successes");
 let trace = TraceContext { trace_id: [7_u8; 16], span_id: [3_u8; 8] }; assert_eq!((trace.trace_id, trace.span_id), ([7_u8; 16], [3_u8; 8]), "trace ids carried");
}

#[test] fn plugin_registry_and_metrics_snapshot() {
 let mut registry = ExtensionDescriptor::new(); registry.add(Arc::new(DemoPlugin)); registry.boot().expect("boot"); registry.shutdown(); assert!(registry.boot().is_err(), "registry rejects boot after shutdown"); orion_contracts::record_http_error();
 assert!(orion_contracts::http_errors_total() >= 1, "public metric recorded");
 // Limit: CLI graph/metrics renderers are not linked; runtime plugins and contracts metrics are linked.
}
