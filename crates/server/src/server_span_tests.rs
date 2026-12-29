//! Unit-adjacent tests for server-span capture, derivation, and batching.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use orion_contracts::{
    AccessLogMode, DomainError, OperationCall, OperationInvoker, OperationOutput,
};
use orion_contracts::observe::{ExportOutcome, FinishedSpan, SpanExporter, TraceState};

use crate::access_log::AccessLogRuntime;
use crate::access_log_tests::{VecExporter, VecSink, roundtrip};
use crate::http_server::HttpRequest;
use orion_mux::mux::{HttpProtocolAdapter, MatchPriority, ProtocolMux};
use crate::server_span::{ServerSpanCapture, SpanRuntime};

#[derive(Debug)]
struct MetaHttp;

impl HttpProtocolAdapter for MetaHttp {
    fn name(&self) -> &'static str {
        "meta"
    }
    fn matches_http(&self, _method: &str, _path: &str, _upgrade: Option<&str>) -> MatchPriority {
        MatchPriority::NoMatch
    }
    fn routes_metadata(&self) -> &'static [(&'static str, &'static str)] {
        &[("POST", "/orders/{id}"), ("GET", "/health")]
    }
}

fn request(method: &str, path: &str) -> HttpRequest {
    HttpRequest {
        method: String::from(method),
        path: String::from(path),
        headers: BTreeMap::from([(
            String::from("traceparent"),
            String::from("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
        )]),
        body: Vec::new(),
        is_http2: false,
    }
}

#[test]
fn capture_links_parent_names_template_and_finish_exports() {
    let mut mux = ProtocolMux::new();
    mux.register_http(Box::new(MetaHttp));
    let exporter = VecExporter { spans: Arc::new(Mutex::new(Vec::new())) };
    let captured = Arc::clone(&exporter.spans);
    let capture = ServerSpanCapture::capture(
        &request("POST", "/orders/42"),
        &mux,
        SpanRuntime::new(Arc::new(exporter), orion_contracts::SampleRate::new(orion_contracts::SampleRate::MAX).expect("max rate is valid")),
    );
    capture.finish(201);

    let spans = captured.lock().expect("spans lock");
    assert_eq!(spans.len(), 1, "exactly one span exported: {spans:?}");
    let span = &spans[0];
    assert_eq!(
        span.context.trace_id[0],
        0x4b,
        "trace id continues the inbound trace: {span:?}"
    );
    assert_eq!(
        span.parent_span_id,
        Some([0x00, 0xf0, 0x67, 0xaa, 0x0b, 0xa9, 0x02, 0xb7]),
        "parent is the inbound span id"
    );
    assert_ne!(span.context.span_id, [0_u8; 8], "a child span id was derived");
    assert_eq!(span.name, "/orders/{id}", "template name, never the raw path");
    assert_eq!(span.status, 201, "terminal status kept");
    assert!(span.end_unix_nano >= span.start_unix_nano, "instants ordered");
    let keys: Vec<&str> = span.attributes.iter().map(|attr| attr.key).collect();
    assert_eq!(
        keys,
        vec!["http.request.method", "http.response.status_code", "http.route", ""],
        "closed attributes in order: {keys:?}"
    );
    assert!(
        capture
            .trace_state
            .is_none(),
        "absent tracestate stays absent"
    );
}

#[test]
fn identical_requests_without_parent_derive_distinct_ids() {
    let mux = ProtocolMux::new();
    let runtime = || {
        SpanRuntime::all(Arc::new(VecExporter { spans: Arc::new(Mutex::new(Vec::new())) }))
    };
    let mut plain = request("GET", "/health");
    plain.headers.remove("traceparent");
    let first = ServerSpanCapture::capture(&plain, &mux, runtime());
    let second = ServerSpanCapture::capture(&plain, &mux, runtime());
    assert_ne!(first.context().trace_id, second.context().trace_id, "derivation mixes a per-capture counter into the trace id");
    assert_ne!(first.context().span_id, second.context().span_id, "span ids stay distinct per capture");
}

#[derive(Debug)]
struct RejectExporter;

impl SpanExporter for RejectExporter {
    fn export(
        &self,
        _spans: &[FinishedSpan],
        _state: Option<&TraceState<'_>>,
    ) -> Result<ExportOutcome, DomainError> {
        Ok(ExportOutcome::Rejected)
    }
}

#[test]
fn batched_runtime_buffers_until_flush_and_counts_rejections() {
    let exporter = VecExporter { spans: Arc::new(Mutex::new(Vec::new())) };
    let captured = Arc::clone(&exporter.spans);
    let runtime = SpanRuntime::new_batched(
        Arc::new(exporter),
        orion_contracts::SampleRate::new(orion_contracts::SampleRate::MAX).expect("max rate"),
    );
    let consumer = runtime.clone();
    crate::export_user_span(&consumer, FinishedSpan::new(
        orion_contracts::TraceContext { trace_id: [1; 16], span_id: [2; 8] },
        "batched.work",
        0,
        1_000_000,
        200,
    ));
    assert!(captured.lock().expect("spans lock").is_empty(), "batched span waits for flush");
    runtime.flush();
    assert_eq!(captured.lock().expect("spans lock").len(), 1, "flush delivers the buffered span");

    let rejecting = SpanRuntime::new_batched(
        Arc::new(RejectExporter),
        orion_contracts::SampleRate::new(orion_contracts::SampleRate::MAX).expect("max rate"),
    );
    crate::export_user_span(&rejecting, FinishedSpan::new(
        orion_contracts::TraceContext { trace_id: [1; 16], span_id: [3; 8] },
        "batched.dropped",
        0,
        1,
        200,
    ));
    rejecting.flush();
    assert_eq!(rejecting.dropped_spans(), 1, "rejected batch is dropped and counted");
}

#[test]
fn unmatched_route_falls_back_to_the_method_label() {
    let mux = ProtocolMux::new();
    let exporter = VecExporter { spans: Arc::new(Mutex::new(Vec::new())) };
    let capture = ServerSpanCapture::capture(
        &request("DELETE", "/elsewhere"),
        &mux,
        SpanRuntime::new(Arc::new(exporter), orion_contracts::SampleRate::new(orion_contracts::SampleRate::MAX).expect("max rate is valid")),
    );
    assert_eq!(capture.name, "DELETE", "method token is the fallback name");
    assert_eq!(capture.route, None, "no route attribute without a template");
}

#[derive(Debug)]
struct CapturingInvoker {
    seen: Arc<Mutex<BTreeMap<String, String>>>,
}

impl OperationInvoker for CapturingInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a orion_contracts::CallContext,
        call: OperationCall,
    ) -> orion_contracts::BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            *self.seen.lock().expect("seen lock") = call.metadata.clone();
            Ok(OperationOutput { status: 200, payload: call.payload, metadata: BTreeMap::new() })
        })
    }
}

#[test]
fn pipeline_stamps_validated_ambient_trace_metadata() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let sink = VecSink::default();
        let access_log = AccessLogRuntime::new(Arc::new(sink), AccessLogMode::All, 1_000);
        let seen = Arc::new(Mutex::new(BTreeMap::new()));
        let response = roundtrip(
            Arc::new(CapturingInvoker { seen: Arc::clone(&seen) }),
            access_log.clone(),
            b"GET /ambient HTTP/1.1\r\nHost: api.test\r\ntraceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\ntracestate: vendor=v1\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200"), "ambient response: {response}");
        let (stamped_traceparent, stamped_tracestate) = {
            let metadata = seen.lock().expect("seen lock");
            (
                metadata.get("traceparent").cloned(),
                metadata.get("tracestate").cloned(),
            )
        };
        assert_eq!(
            stamped_traceparent.as_deref(),
            Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
            "valid traceparent stamped into call metadata"
        );
        assert_eq!(stamped_tracestate.as_deref(), Some("vendor=v1"), "valid tracestate stamped");

        let response = roundtrip(
            Arc::new(CapturingInvoker { seen: Arc::clone(&seen) }),
            access_log,
            b"GET /ambient HTTP/1.1\r\nHost: api.test\r\ntraceparent: junk\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200"), "junk response: {response}");
        let metadata = seen.lock().expect("seen lock");
        assert!(!metadata.contains_key("traceparent"), "invalid traceparent never stamped: {metadata:?}");
    });
}

#[test]
fn with_user_span_measures_exports_and_returns_the_value() {
    let exporter = Arc::new(VecExporter { spans: Arc::new(Mutex::new(Vec::new())) });
    let captured = Arc::clone(&exporter.spans);
    let runtime = SpanRuntime::all(exporter);
    let parent = orion_contracts::TraceContext::parse_traceparent(
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
    )
    .expect("valid parent");
    let mut ran = false;
    let value = crate::with_user_span(&runtime, &parent, "handler.callback", 42, || {
        ran = true;
        (201_u16, 201_u16)
    });
    assert!(ran, "callback executed");
    assert_eq!(value, 201, "callback value returned");
    let spans = captured.lock().expect("spans lock");
    assert_eq!(spans.len(), 1, "callback span exported: {spans:?}");
    assert_eq!(spans[0].name, "handler.callback", "callback name kept");
    assert_eq!(spans[0].status, 201, "callback status kept");
    assert_eq!(spans[0].context.span_id, 42_u64.to_le_bytes(), "seed derives span id");
}

#[test]
fn inbound_traceparent_sampled_flag_controls_capture_and_propagation() {
    let mux = ProtocolMux::new();
    let exporter = Arc::new(VecExporter { spans: Arc::new(Mutex::new(Vec::new())) });
    let captured = Arc::clone(&exporter.spans);
    let runtime = SpanRuntime::all(exporter);

    let mut unsampled_req = request("GET", "/ambient");
    unsampled_req.headers.insert(
        String::from("traceparent"),
        String::from("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00"),
    );
    let cap_unsampled = ServerSpanCapture::capture(&unsampled_req, &mux, runtime);
    assert!(!cap_unsampled.is_sampled(), "-00 disables server span sampling");
    assert!(cap_unsampled.traceparent().ends_with("-00"), "propagates -00");
    cap_unsampled.finish(200);
    assert!(captured.lock().expect("spans lock").is_empty(), "-00 never exports");

    let mut sampled_req = request("GET", "/ambient");
    sampled_req.headers.insert(
        String::from("traceparent"),
        String::from("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
    );
    let low_rate = SpanRuntime::new(
        Arc::new(VecExporter { spans: Arc::clone(&captured) }),
        orion_contracts::SampleRate::new(1).expect("low rate"),
    );
    let cap_sampled = ServerSpanCapture::capture(&sampled_req, &mux, low_rate);
    assert!(cap_sampled.is_sampled(), "-01 honors upstream sampled decision");
    assert!(cap_sampled.traceparent().ends_with("-01"), "propagates -01");
    cap_sampled.finish(200);
    assert_eq!(captured.lock().expect("spans lock").len(), 1, "-01 exports despite low fallback rate");
}
