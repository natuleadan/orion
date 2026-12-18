//! Integration tests for access-log emission through `handle_connection`.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use orion_contracts::{
    AccessLogMode, CancellationToken, DomainError, ErrorKind, LogSink, OperationCall,
    OperationInvoker, OperationOutput, status_class_snapshot,
};

use orion_contracts::observe::{ExportOutcome, FinishedSpan, SpanExporter, TraceState};

use crate::access_log::AccessLogRuntime;
use crate::builder::AppBuilder;
use crate::admission::ConnectionAdmission;
use crate::http_dispatch::handle_connection;
use crate::http_targets::ConnectionTargets;
use crate::mux::ProtocolMux;
use crate::pipeline::Pipeline;
use crate::route_policies::RoutePolicies;

#[derive(Debug, Default)]
pub(crate) struct VecSink {
    pub(crate) lines: Arc<Mutex<Vec<String>>>,
    pub(crate) flush_calls: Arc<std::sync::atomic::AtomicU64>,
    pub(crate) close_calls: Arc<std::sync::atomic::AtomicU64>,
}

impl LogSink for VecSink {
    fn emit(&self, line: &str) {
        self.lines.lock().expect("sink lock").push(String::from(line));
    }
    fn flush(&self) {
        self.flush_calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    fn close(&self) {
        self.close_calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

#[derive(Debug)]
pub(crate) struct Echo;

impl OperationInvoker for Echo {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a orion_contracts::CallContext,
        call: OperationCall,
    ) -> orion_contracts::BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            Ok(OperationOutput { status: 200, payload: call.payload, metadata: BTreeMap::new() })
        })
    }
}

#[derive(Debug)]
struct Boom;

impl OperationInvoker for Boom {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a orion_contracts::CallContext,
        _call: OperationCall,
    ) -> orion_contracts::BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move { panic!("adversarial panic") })
    }
}

pub(crate) async fn roundtrip(
    invoker: Arc<dyn OperationInvoker>,
    runtime: AccessLogRuntime,
    request: &[u8],
) -> String {
    roundtrip_with(invoker, runtime, None, request).await
}

pub(crate) async fn roundtrip_with(
    invoker: Arc<dyn OperationInvoker>,
    runtime: AccessLogRuntime,
    admission: Option<ConnectionAdmission>,
    request: &[u8],
) -> String {
    let (mut client, server) = tokio::io::duplex(65_536);
    let peer: std::net::SocketAddr = "1.2.3.4:5678".parse().expect("peer");
    let policies = RoutePolicies { access_log: Some(runtime), ..RoutePolicies::default() };
    let targets = ConnectionTargets {
        mux: Arc::new(ProtocolMux::new()),
        invoker,
        factory: Arc::new(Pipeline::new),
        admission,
        policies,
        cancellation: CancellationToken::new(),
        hooks: None,
        transport_security: crate::http_version::TransportSecurity::Plain,
        peer_credentials: None,
    };
    client.write_all(request).await.expect("write request");
    handle_connection(server, peer, targets, crate::HttpTransportVersion::Http1).await;
    let mut out = Vec::new();
    tokio::time::timeout(std::time::Duration::from_secs(5), client.read_to_end(&mut out))
        .await
        .expect("no hang")
        .expect("read");
    String::from_utf8_lossy(&out).into_owned()
}

#[test]
fn access_log_emits_for_dispatched_errors_and_skips_successes() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let sink = VecSink::default();
        let lines = Arc::clone(&sink.lines);
        let access_log = AccessLogRuntime::new(Arc::new(sink), AccessLogMode::Skip2xx, 1_000);

        let ok = roundtrip(
            Arc::new(Echo),
            access_log.clone(),
            b"GET /ok HTTP/1.1\r\nHost: api.test\r\nx-request-id: req-7\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(ok.starts_with("HTTP/1.1 200"), "echo response: {ok}");
        assert!(lines.lock().expect("lines lock").is_empty(), "2xx skipped under Skip2xx");

        let failed = roundtrip(
            Arc::new(Boom),
            access_log.clone(),
            b"GET /health HTTP/1.1\r\nHost: api.test\r\nx-request-id: req-9\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(failed.starts_with("HTTP/1.1 500"), "panic response: {failed}");
        let hostile = roundtrip(
            Arc::new(Boom),
            access_log.clone(),
            b"GET /health HTTP/1.1\r\nHost: api.test\r\nx-request-id: req-9 status=999\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(hostile.starts_with("HTTP/1.1 500"), "hostile response: {hostile}");
        let lines = lines.lock().expect("lines lock");
        assert_eq!(lines.len(), 2, "error plus hostile request emitted exactly once each: {lines:?}");
        assert!(
            !lines[1].contains("status=999"),
            "forged field from request_id must not appear: {}",
            lines[1]
        );
        assert!(lines[1].contains("request_id=req-9"), "tokenized request id kept: {}", lines[1]);
        let line = &lines[0];
        assert!(line.contains("method=GET"), "{line}");
        assert!(line.contains("path=/health"), "{line}");
        assert!(line.contains("status=500"), "{line}");
        assert!(line.contains("duration_ms="), "{line}");
        assert!(line.contains("request_id=req-9"), "{line}");
    });
}

#[test]
fn pre_dispatch_rejections_emit_access_log_and_red() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let sink = VecSink::default();
        let lines = Arc::clone(&sink.lines);
        let access_log = AccessLogRuntime::new(Arc::new(sink), AccessLogMode::All, 1_000);
        let before = status_class_snapshot();

        // Socket admission rejects before any request head exists.
        let refused = roundtrip_with(
            Arc::new(Echo),
            access_log.clone(),
            Some(ConnectionAdmission::new(0, 1)),
            b"GET /refused HTTP/1.1\r\nHost: api.test\r\n\r\n",
        )
        .await;
        assert!(refused.starts_with("HTTP/1.1 503"), "admission response: {refused}");

        // A head that cannot be parsed never reaches dispatch.
        let garbage = roundtrip(Arc::new(Echo), access_log.clone(), b"GARBAGE\r\n\r\n").await;
        assert!(garbage.starts_with("HTTP/1.1 400"), "unreadable head response: {garbage}");

        // Request admission rejects after capture but before sanitization.
        let limited = roundtrip_with(
            Arc::new(Echo),
            access_log.clone(),
            Some(ConnectionAdmission::new(1, 0)),
            b"GET /pre HTTP/1.1\r\nHost: api.test\r\nx-request-id: req-pre\r\n\r\n",
        )
        .await;
        assert!(limited.starts_with("HTTP/1.1 503"), "request admission response: {limited}");

        // Inbound sanitization rejects a bidi control in a header value.
        let hostile = "GET /bidi HTTP/1.1\r\nHost: api.test\r\nx-note: a\u{202e}b\r\n\r\n".to_string();
        let sanitized = roundtrip(Arc::new(Echo), access_log.clone(), hostile.as_bytes()).await;
        let wire_status = sanitized
            .split_whitespace()
            .nth(1)
            .expect("status token in response line")
            .to_owned();

        let lines = lines.lock().expect("lines lock");
        assert_eq!(lines.len(), 4, "one line per pre-dispatch rejection: {lines:?}");
        assert!(lines[0].contains("method= path= status=503"), "empty fields before parse: {}", lines[0]);
        assert!(lines[0].contains("duration_ms="), "duration recorded: {}", lines[0]);
        assert!(lines[1].contains("status=400"), "read failure status: {}", lines[1]);
        assert!(lines[2].contains("path=/pre"), "captured before request admission: {}", lines[2]);
        assert!(lines[2].contains("request_id=req-pre"), "request id captured: {}", lines[2]);
        assert!(lines[3].contains("path=/bidi"), "captured before sanitization: {}", lines[3]);
        assert!(
            lines[3].contains(&format!("status={wire_status}")),
            "logged status matches the wire status {wire_status}: {}",
            lines[3]
        );
        drop(lines);

        // RED is a process-wide counter shared with parallel tests, so the
        // assertion is a lower bound per class rather than an exact delta.
        let after = status_class_snapshot();
        assert!(
            after.server_error >= before.server_error + 2,
            "503 rejections recorded in RED: {before:?} -> {after:?}"
        );
        assert!(
            after.client_error > before.client_error,
            "400 read failure recorded in RED: {before:?} -> {after:?}"
        );
    });
}

#[derive(Debug)]
pub(crate) struct VecExporter {
    pub(crate) spans: Arc<Mutex<Vec<FinishedSpan>>>,
}

impl SpanExporter for VecExporter {
    fn export(
        &self,
        spans: &[FinishedSpan],
        _state: Option<&TraceState<'_>>,
    ) -> Result<ExportOutcome, DomainError> {
        let mut captured = self
            .spans
            .lock()
            .map_err(|_poisoned| DomainError::new(ErrorKind::Internal, "TEST_SINK_LOCK", "spans lock poisoned"))?;
        captured.extend(spans.iter().copied());
        Ok(ExportOutcome::Accepted)
    }
}

#[derive(Debug)]
pub(crate) struct NullExporter;

impl SpanExporter for NullExporter {
    fn export(
        &self,
        _spans: &[FinishedSpan],
        _state: Option<&TraceState<'_>>,
    ) -> Result<ExportOutcome, DomainError> {
        Ok(ExportOutcome::Accepted)
    }
}

pub(crate) async fn roundtrip_span(
    exporter: Arc<VecExporter>,
    access_log: AccessLogRuntime,
    rate: orion_contracts::SampleRate,
    request: &[u8],
) -> String {
    let (mut client, server) = tokio::io::duplex(65_536);
    let peer: std::net::SocketAddr = "1.2.3.4:5678".parse().expect("peer");
    let policies = RoutePolicies {
        access_log: Some(access_log),
        span_exporter: Some(crate::server_span::SpanRuntime::new(exporter, rate)),
        ..RoutePolicies::default()
    };
    let targets = ConnectionTargets {
        mux: Arc::new(ProtocolMux::new()),
        invoker: Arc::new(Echo),
        factory: Arc::new(Pipeline::new),
        admission: None,
        policies,
        cancellation: CancellationToken::new(),
        hooks: None,
        transport_security: crate::http_version::TransportSecurity::Plain,
        peer_credentials: None,
    };
    client.write_all(request).await.expect("write request");
    handle_connection(server, peer, targets, crate::HttpTransportVersion::Http1).await;
    let mut out = Vec::new();
    tokio::time::timeout(std::time::Duration::from_secs(5), client.read_to_end(&mut out))
        .await
        .expect("no hang")
        .expect("read");
    String::from_utf8_lossy(&out).into_owned()
}

#[test]
fn dispatched_request_exports_one_linked_server_span() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let exporter = Arc::new(VecExporter { spans: Arc::new(Mutex::new(Vec::new())) });
        let captured = Arc::clone(&exporter.spans);
        let sink = VecSink::default();
        let log_lines = Arc::clone(&sink.lines);
        let access_log = AccessLogRuntime::new(Arc::new(sink), AccessLogMode::All, 1_000);
        let response = roundtrip_span(
            exporter,
            access_log,
            orion_contracts::SampleRate::new(orion_contracts::SampleRate::MAX).expect("max rate"),
            b"GET /health HTTP/1.1\r\nHost: api.test\r\ntraceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\ntracestate: vendor=v1\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200"), "echo response: {response}");

        let spans = captured.lock().expect("spans lock");
        assert_eq!(spans.len(), 1, "exactly one server span exported: {spans:?}");
        let span = &spans[0];
        assert_eq!(span.context.trace_id[0], 0x4b, "trace continues inbound: {span:?}");
        assert_eq!(
            span.parent_span_id,
            Some([0x00, 0xf0, 0x67, 0xaa, 0x0b, 0xa9, 0x02, 0xb7]),
            "parent is the inbound span"
        );
        assert_eq!(span.name, "GET", "empty mux falls back to the method label");
        assert_eq!(span.status, 200, "terminal status kept");
        assert!(span.end_unix_nano >= span.start_unix_nano, "instants ordered");
        let expected_span_id: String = span.context.span_id.iter().fold(String::new(), |mut acc, byte| { let _ = write!(acc, "{byte:02x}"); acc });
        let lines = log_lines.lock().expect("lines lock");
        assert_eq!(lines.len(), 1, "one access line: {lines:?}");
        assert!(
            lines[0].contains(&format!("span_id={expected_span_id}")),
            "access log correlates the server span: {}",
            lines[0]
        );
        drop(lines);
        assert_eq!(span.attributes[0].key, "http.method", "method attribute first");
        assert_eq!(span.attributes[1].key, "http.status_code", "status attribute second");
    });
}

#[test]
fn span_exporter_stays_off_unless_configured() {
    let addr: std::net::SocketAddr = "127.0.0.1:0".parse().expect("loopback addr");
    let app = AppBuilder::default()
        .with_bind(crate::server_config::BindAddress::Tcp(addr))
        .with_invoker(Arc::new(Echo))
        .with_span_exporter(Arc::new(NullExporter))
        .build()
        .expect("build app with span exporter");
    assert!(app.span_exporter.is_some(), "builder span exporter reaches the built app");

    let bare = AppBuilder::default()
        .with_bind(crate::server_config::BindAddress::Tcp(addr))
        .with_invoker(Arc::new(Echo))
        .build()
        .expect("build app without span exporter");
    assert!(bare.span_exporter.is_none(), "server spans stay off unless configured");
}

#[test]
fn query_secrets_are_redacted_in_access_log_paths() {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
    runtime.block_on(async {
        let sink = VecSink::default();
        let lines = Arc::clone(&sink.lines);
        let access_log = AccessLogRuntime::new(Arc::new(sink), AccessLogMode::All, 1_000);
        let response = roundtrip(
            Arc::new(Echo),
            access_log,
            b"GET /callback?token=secret-tok&page=2&secret=top HTTP/1.1\r\nHost: api.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200"));
        let lines = lines.lock().expect("lines");
        assert_eq!(lines.len(), 1);
        assert!(!lines[0].contains("secret-tok") && !lines[0].contains("top"), "secret leaked: {}", lines[0]);
        assert!(lines[0].contains("path=/callback?token=[REDACTED]&page=2&secret=[REDACTED]"), "path redacted: {}", lines[0]);
    });
}

#[test]
fn access_log_omits_subject_by_default_and_includes_when_enabled() {
    use orion_contracts::{AccessLogMode, LogSink};
    use std::sync::{Arc, Mutex};

    struct Collect(Arc<Mutex<Vec<String>>>);
    impl LogSink for Collect {
        fn emit(&self, line: &str) { self.0.lock().expect("lock").push(line.to_owned()); }
    }

    let omitted = Arc::new(Mutex::new(Vec::new()));
    let rt_omit = super::access_log::AccessLogRuntime::new(
        Arc::new(Collect(Arc::clone(&omitted))),
        AccessLogMode::All,
        1_000,
    );
    let mut cap = super::access_log::LogCapture {
        method: String::from("GET"),
        path: String::from("/orders"),
        request_id: String::from("req-1"),
        trace_id: String::new(),
        span_id: String::new(),
        request_body_bytes: 0,
        subject: Some(String::from("user-42")),
        is_sse: false,
    };
    rt_omit.maybe_emit(&cap, 200, 1, 2, None);
    let omit_lines = omitted.lock().expect("lock");
    assert!(!omit_lines[0].contains("subject="), "subject omitted by default: {}", omit_lines[0]);

    let included = Arc::new(Mutex::new(Vec::new()));
    let rt_inc = super::access_log::AccessLogRuntime::new(
        Arc::new(Collect(Arc::clone(&included))),
        AccessLogMode::All,
        1_000,
    )
    .with_subject_mode(super::access_log::AccessLogSubjectMode::Include);
    cap.subject = Some(String::from("user-42"));
    rt_inc.maybe_emit(&cap, 200, 1, 2, None);
    let inc_lines = included.lock().expect("lock");
    assert!(inc_lines[0].contains("subject=user-42"), "subject included opt-in: {}", inc_lines[0]);
}

#[test]
fn dispatch_populates_subject_and_builder_order_is_independent() {
    use orion_contracts::{AccessLogMode, LogSink};
    use std::sync::{Arc, Mutex};

    struct Collect(Arc<Mutex<Vec<String>>>);
    impl LogSink for Collect {
        fn emit(&self, line: &str) {
            self.0.lock().expect("lock").push(line.to_owned());
        }
    }
    struct FixedAuth;
    impl crate::pipeline::AuthHook for FixedAuth {
        fn authenticate(&self, _headers: &std::collections::BTreeMap<String, String>) -> Result<Option<String>, orion_contracts::DomainError> {
            Ok(Some(String::from("svc-99")))
        }
    }

    let lines = Arc::new(Mutex::new(Vec::new()));
    let builder = crate::builder::AppBuilder::new().with_access_log_subject_mode(super::access_log::AccessLogSubjectMode::Include).with_access_log(Arc::new(Collect(Arc::clone(&lines))), AccessLogMode::All);
    assert!(builder.access_log.as_ref().is_some_and(super::access_log::AccessLogRuntime::includes_subject));
    let runtime = builder.access_log.expect("access_log configured");
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
    rt.block_on(async {
        let targets = crate::http_targets::ConnectionTargets { mux: Arc::new(ProtocolMux::new()), invoker: Arc::new(Echo), factory: Arc::new(|| crate::pipeline::Pipeline::new().with_auth(Box::new(FixedAuth))), admission: None, policies: crate::route_policies::RoutePolicies { access_log: Some(runtime), ..crate::route_policies::RoutePolicies::default() }, cancellation: CancellationToken::new(), hooks: None, transport_security: crate::http_version::TransportSecurity::Plain, peer_credentials: None };
        let (mut client_side, mut server_side) = tokio::io::duplex(4_096);
        let peer = std::net::SocketAddr::from(([127, 0, 0, 1], 12345));
        let req = crate::http_server::HttpRequest { method: String::from("GET"), path: String::from("/ok"), headers: std::collections::BTreeMap::new(), body: Vec::new(), is_http2: false };
        let _ = crate::http_dispatch::finish_connection(&mut server_side, targets, crate::request_hooks::request_id_from(&req), req, peer, crate::http_io::ConnectionDisposition::Close, crate::http_io::ResponseVersion::Http11).await;
        drop(server_side);
        let mut sink_buf = Vec::new();
        let _ = tokio::io::AsyncReadExt::read_to_end(&mut client_side, &mut sink_buf).await;
    });
    let logged = lines.lock().expect("lock");
    assert_eq!(logged.len(), 1);
    assert!(logged[0].contains("subject=svc-99"), "real dispatch emitted subject: {}", logged[0]);
}



#[test]
fn finish_connection_logs_the_caller_request_id() {
    let sink = Arc::new(VecSink::default());
    let lines = Arc::clone(&sink.lines);
    let runtime = AccessLogRuntime::new(sink, AccessLogMode::All, 1_000);
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
    rt.block_on(async {
        let targets = ConnectionTargets {
            mux: Arc::new(ProtocolMux::new()),
            invoker: Arc::new(Echo),
            factory: Arc::new(Pipeline::new),
            admission: None,
            policies: RoutePolicies { access_log: Some(runtime), ..RoutePolicies::default() },
            cancellation: CancellationToken::new(),
            hooks: None,
            transport_security: crate::http_version::TransportSecurity::Plain,
            peer_credentials: None,
        };
        let (mut client_side, mut server_side) = tokio::io::duplex(4_096);
        let peer = std::net::SocketAddr::from(([127, 0, 0, 1], 12345));
        let req = crate::http_server::HttpRequest { method: String::from("GET"), path: String::from("/ok"), headers: BTreeMap::new(), body: Vec::new(), is_http2: false };
        let _ = crate::http_dispatch::finish_connection(&mut server_side, targets, String::from("req-custom-platinum"), req, peer, crate::http_io::ConnectionDisposition::Close, crate::http_io::ResponseVersion::Http11).await;
        drop(server_side);
        let mut sink_buf = Vec::new(); let _ = tokio::io::AsyncReadExt::read_to_end(&mut client_side, &mut sink_buf).await;
    });
    let logged = lines.lock().expect("lock");
    assert_eq!(logged.len(), 1, "one access log line: {logged:?}");
    assert!(logged[0].contains("request_id=req-custom-platinum"), "access log carries the threaded id: {}", logged[0]);
}
