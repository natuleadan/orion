//! Integration tests for the facade observability wiring.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use orion_contracts::metrics_registry::InstrumentCatalog;
use orion_contracts::{
    AccessLogMode, CancellationToken, DomainError, ErrorKind, OperationCall, OperationInvoker,
    OperationOutput,
};

use crate::access_log::AccessLogRuntime;
use crate::access_log_tests::{Echo, VecExporter, VecSink, roundtrip, roundtrip_span};
use crate::builder::AppBuilder;
use crate::http_dispatch::handle_connection;
use crate::http_targets::ConnectionTargets;
use orion_mux::mux::ProtocolMux;
use crate::pipeline::Pipeline;
use crate::server_span::SpanRuntime;
use crate::route_policies::RoutePolicies;

#[derive(Debug)]
struct GaugingInvoker {
    seen: Arc<Mutex<u64>>,
}

impl OperationInvoker for GaugingInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a orion_contracts::CallContext,
        call: OperationCall,
    ) -> orion_contracts::BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            *self.seen.lock().expect("seen lock") = orion_contracts::requests_in_flight();
            Ok(OperationOutput { status: 200, payload: call.payload, metadata: BTreeMap::new() })
        })
    }
}

#[test]
fn in_flight_gauge_rises_during_dispatch() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let sink = VecSink::default();
        let access_log = AccessLogRuntime::new(Arc::new(sink), AccessLogMode::All, 1_000);
        let seen = Arc::new(Mutex::new(0_u64));
        // Lower-bound assertion (process-wide gauge, parallel siblings may
        // mask one roundtrip): retry a bounded number of times.
        let mut observed = false;
        for _attempt in 0..4 {
            let before = orion_contracts::requests_in_flight();
            let response = roundtrip(Arc::new(GaugingInvoker { seen: Arc::clone(&seen) }), access_log.clone(), b"GET /gauge HTTP/1.1\r\nHost: api.test\r\nConnection: close\r\n\r\n").await;
            assert!(response.starts_with("HTTP/1.1 200"), "gauge response: {response}");
            observed = *seen.lock().expect("seen lock") > before;
            if observed { break; }
        }
        assert!(observed, "gauge entered during dispatch");
    });
}

#[test]
fn sampled_out_span_never_exports_but_log_keeps_span_id() {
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
            orion_contracts::SampleRate::new(0).expect("zero rate is valid"),
            b"GET /health HTTP/1.1\r\nHost: api.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200"), "echo response: {response}");
        assert!(
            captured.lock().expect("spans lock").is_empty(),
            "rate zero samples out every span"
        );
        let lines = log_lines.lock().expect("lines lock");
        assert_eq!(lines.len(), 1, "access line still emitted: {lines:?}");
        assert!(!lines[0].trim_end().ends_with("span_id="), "span id captured even when unsampled: {}", lines[0]);
        assert!(!lines[0].contains("trace_id= span_id="), "root trace id joins the log line: {}", lines[0]);
    });
}

#[derive(Debug)]
struct RouteMetaHttp;

impl orion_mux::mux::HttpProtocolAdapter for RouteMetaHttp {
    fn name(&self) -> &'static str {
        "route-meta"
    }
    fn matches_http(
        &self,
        _method: &str,
        _path: &str,
        _upgrade: Option<&str>,
    ) -> orion_mux::mux::MatchPriority {
        orion_mux::mux::MatchPriority::NoMatch
    }
    fn routes_metadata(&self) -> &'static [(&'static str, &'static str)] {
        &[("GET", "/orders/{id}")]
    }
}

async fn roundtrip_route(invoker: Arc<dyn OperationInvoker>, request: &[u8]) -> String {
    let (mut client, server) = tokio::io::duplex(65_536);
    let peer: std::net::SocketAddr = "1.2.3.4:5678".parse().expect("peer");
    let mut mux = ProtocolMux::new();
    mux.register_http(Box::new(RouteMetaHttp));
    let policies =
        RoutePolicies { metrics_opt_ins: crate::route_policies::MetricsOptIns { status: true, ..Default::default() }, telemetry_gate: crate::route_policies::TelemetryGate::On, ..RoutePolicies::default() };
    let targets = ConnectionTargets {
        mux: Arc::new(mux),
        invoker,
        factory: Arc::new(Pipeline::new),
        admission: None,
        policies: Arc::new(policies),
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
fn metrics_registry_and_route_metrics_propagate_from_builder() {
    let addr: std::net::SocketAddr = "127.0.0.1:0".parse().expect("loopback addr");
    let app = AppBuilder::default()
        .with_bind(crate::server_config::BindAddress::Tcp(addr))
        .with_invoker(Arc::new(Echo))
        .with_metrics_registry(Arc::new(InstrumentCatalog::new()))
        .with_route_status_metrics()
        .build()
        .expect("build app with registry and route metrics");
    assert!(app.metrics_registry.is_some(), "builder registry reaches the built app");
    assert!(app.metrics_opt_ins.status, "builder route metrics flag reaches the built app");

    let bare = AppBuilder::default()
        .with_bind(crate::server_config::BindAddress::Tcp(addr))
        .with_invoker(Arc::new(Echo))
        .build()
        .expect("build app without registry");
    let batched = AppBuilder::default()
        .with_bind(crate::server_config::BindAddress::Tcp(addr))
        .with_invoker(Arc::new(Echo))
        .with_span_exporter_batched(
            Arc::new(crate::access_log_tests::NullExporter),
            orion_contracts::SampleRate::new(orion_contracts::SampleRate::MAX).expect("max rate"),
        )
        .build()
        .expect("build app with batched spans");
    assert!(batched.span_exporter.is_some(), "batched span runtime reaches the built app");
    assert_eq!(
        batched.span_exporter.as_ref().expect("runtime present").dropped_spans(),
        0,
        "no drops before any span"
    );

    assert!(bare.metrics_registry.is_none(), "registry stays off unless configured");
    assert!(!bare.metrics_opt_ins.status, "route metrics stay off unless configured");
}

#[test]
fn route_status_metrics_record_the_template_when_opted_in() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let response = roundtrip_route(
            Arc::new(Echo),
            b"GET /orders/9 HTTP/1.1\r\nHost: api.test\r\nAccept: application/json\r\naccept-version: v2\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200"), "echo response: {response}");
        let (_, body) = crate::http_metrics::prometheus_body_with(None, None, None);
        let text = String::from_utf8_lossy(&body);
        assert!(
            text.contains("orion_http_route_status_total{route=\"/orders/{id}\",method=\"GET\",class=\"2xx\"}"),
            "template recorded under opt-in: {text}"
        );
    });
}

#[test]
fn user_span_exports_linked_to_the_inbound_parent() {
    let exporter = Arc::new(VecExporter { spans: Arc::new(Mutex::new(Vec::new())) });
    let captured = Arc::clone(&exporter.spans);
    let runtime = crate::server_span::SpanRuntime::new(
        exporter,
        orion_contracts::SampleRate::new(orion_contracts::SampleRate::MAX).expect("max rate"),
    );
    let parent = orion_contracts::TraceContext::parse_traceparent(
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
    )
    .expect("valid parent");
    let span = crate::user_span(&parent, "handler.work", 0, 2_000_000, 200, 7);
    crate::export_user_span(&runtime, span);

    let dropped = crate::server_span::SpanRuntime::new(
        Arc::new(VecExporter { spans: Arc::new(Mutex::new(Vec::new())) }),
        orion_contracts::SampleRate::new(0).expect("zero rate"),
    );
    crate::export_user_span(&dropped, crate::user_span(&parent, "handler.dropped", 0, 1, 200, 8));

    let spans = captured.lock().expect("spans lock");
    assert_eq!(spans.len(), 1, "sampled-in user span exported exactly once: {spans:?}");
    let span = &spans[0];
    assert_eq!(span.context.trace_id[0], 0x4b, "user span continues the inbound trace");
    assert_eq!(
        span.parent_span_id,
        Some([0x00, 0xf0, 0x67, 0xaa, 0x0b, 0xa9, 0x02, 0xb7]),
        "user span links to the inbound parent"
    );
    assert_eq!(span.context.span_id, 7_u64.to_le_bytes(), "seed derives the span id");
    assert_eq!(span.name, "handler.work", "user-chosen name kept");
    assert_eq!(span.duration_ms, 2, "duration derived from instants");
}

#[derive(Debug)]
struct NotFoundInvoker;

impl OperationInvoker for NotFoundInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a orion_contracts::CallContext,
        _call: OperationCall,
    ) -> orion_contracts::BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            Err(DomainError::new(ErrorKind::NotFound, "NOT_FOUND", "no such route"))
        })
    }
}

#[test]
fn unmatched_404_without_template_is_counted() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let sink = VecSink::default();
        let access_log = AccessLogRuntime::new(Arc::new(sink), AccessLogMode::All, 1_000);
        let before = orion_contracts::unmatched_total();
        let response = roundtrip(
            Arc::new(NotFoundInvoker),
            access_log,
            b"GET /nowhere HTTP/1.1\r\nHost: api.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 404"), "unmatched response: {response}");
        assert!(
            orion_contracts::unmatched_total() > before,
            "404 without template counted as unmatched"
        );
    });
}

#[derive(Debug)]
struct FlushExporter {
    flush_calls: Arc<std::sync::atomic::AtomicU64>,
}

impl orion_contracts::observe::SpanExporter for FlushExporter {
    fn export(
        &self,
        _spans: &[orion_contracts::observe::FinishedSpan],
        _state: Option<&orion_contracts::observe::TraceState<'_>>,
    ) -> Result<orion_contracts::observe::ExportOutcome, DomainError> {
        Ok(orion_contracts::observe::ExportOutcome::Accepted)
    }
    fn flush(&self) -> Result<(), DomainError> {
        self.flush_calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }
}

#[test]
fn app_shutdown_flushes_sink_and_span_exporter() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let sink = VecSink::default();
    let sink_flushes = Arc::clone(&sink.flush_calls);
    let sink_closes = Arc::clone(&sink.close_calls);
    let exporter_flushes = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let addr: std::net::SocketAddr = "127.0.0.1:0".parse().expect("loopback addr");
    let app = AppBuilder::default()
        .with_mode(crate::server_config::StartMode::Embedded)
        .with_bind(crate::server_config::BindAddress::Tcp(addr))
        .with_invoker(Arc::new(Echo))
        .with_access_log(Arc::new(sink), AccessLogMode::All)
        .with_span_exporter(Arc::new(FlushExporter { flush_calls: Arc::clone(&exporter_flushes) }))
        .with_slo(100, 20)
        .build()
        .expect("build embedded app");
    assert_eq!(app.slo_window, Some((100, 20)), "slo window reaches the built app");
    runtime.block_on(async { app.run().await.expect("embedded run completes") });
    assert_eq!(sink_flushes.load(std::sync::atomic::Ordering::Relaxed), 1, "sink flushed once at shutdown");
    assert_eq!(sink_closes.load(std::sync::atomic::Ordering::Relaxed), 1, "sink closed once at shutdown");
    assert_eq!(exporter_flushes.load(std::sync::atomic::Ordering::Relaxed), 1, "exporter flushed once at shutdown");
}

#[test]
fn with_user_span_async_measures_exports_and_returns_the_value() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let exporter = Arc::new(VecExporter { spans: Arc::new(Mutex::new(Vec::new())) });
        let captured = Arc::clone(&exporter.spans);
        let span_runtime = SpanRuntime::all(exporter);
        let parent = orion_contracts::TraceContext::parse_traceparent(
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        )
        .expect("valid parent");
        let value = crate::with_user_span_async(&span_runtime, &parent, "handler.async", 43, async {
            tokio::task::yield_now().await;
            (201_u16, 201_u16)
        })
        .await;
        assert_eq!(value, 201, "async callback value returned");
        let spans = captured.lock().expect("spans lock");
        assert_eq!(spans.len(), 1, "async user span exported: {spans:?}");
        assert_eq!(spans[0].name, "handler.async", "async callback name kept");
        assert_eq!(spans[0].status, 201, "async callback status kept");
        assert_eq!(spans[0].context.span_id, 43_u64.to_le_bytes(), "seed derives span id");
    });
}

#[test]
fn admin_exposition_renders_dropped_spans_as_counter() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        // The probe-bind-then-rebind dance can lose the port to a
        // parallel test between drop and serve bind, leaving the
        // server task finished before it ever listens. Retry the
        // whole spawn on a fresh ephemeral port when the task ends
        // without accepting, instead of burning the connect budget.
        let mut stream = None;
        let mut server = None;
        let mut active_token = None;
        for _attempt in 0..20 {
            let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("probe listener");
            let addr = probe.local_addr().expect("local addr");
            drop(probe);
            let span_runtime = SpanRuntime::new_batched(
                Arc::new(crate::access_log_tests::NullExporter),
                orion_contracts::SampleRate::new(orion_contracts::SampleRate::MAX).expect("max rate"),
            );
            let attempt_token = CancellationToken::new();
            let task = tokio::spawn(crate::http_server::serve_admin_with_registry(
                addr,
                attempt_token.clone(),
                None,
                None,
                None,
                None,
                Some(span_runtime),
            ));
            for _ in 0..50 {
                match tokio::net::TcpStream::connect(addr).await {
                    Ok(connected) => {
                        stream = Some(connected);
                        break;
                    }
                    Err(_) if task.is_finished() => break,
                    Err(_) => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
                }
            }
            if stream.is_some() {
                active_token = Some(attempt_token);
                server = Some(task);
                break;
            }
            attempt_token.cancel();
            let _ = tokio::time::timeout(std::time::Duration::from_secs(2), task).await;
        }
        let server_token = active_token.expect("admin token bound");
        let server = server.expect("admin server spawned within bounded retries");
        let mut stream = stream.expect("admin listener accepts");
        stream
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .expect("write scrape");
        let mut body = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(5), stream.read_to_end(&mut body))
            .await
            .expect("scrape completes")
            .expect("read scrape");
        server_token.cancel();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), server).await;
        let text = String::from_utf8_lossy(&body);
        assert!(
            text.contains("# TYPE orion_span_channel_dropped_total counter"),
            "dropped spans render as a monotonic counter: {text}"
        );
        assert!(text.contains("orion_span_channel_dropped_total 0\n"), "zero drops before traffic: {text}");
    });
}

#[test]
fn jwt_preset_wires_bearer_auth_in_one_call() {
    let addr: std::net::SocketAddr = "127.0.0.1:0".parse().expect("loopback addr");
    let app = AppBuilder::default()
        .with_bind(crate::server_config::BindAddress::Tcp(addr))
        .with_invoker(Arc::new(Echo))
        .with_jwt_auth(orion_auth::TokenIssuer::new("k1", b"signing-secret-for-test".to_vec()))
        .build()
        .expect("build app with jwt preset");
    assert!(app.auth.is_some(), "jwt preset reaches the built app auth router");
}

#[test]
fn red_recording_follows_builder_opt_in() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let serve_once = |with_red: bool| async move {
            let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("bind probe listener");
            let addr = probe.local_addr().expect("local addr");
            drop(probe);
            let cancel = CancellationToken::new();
            let mut builder = AppBuilder::default()
                .with_mode(crate::server_config::StartMode::Serve)
                .with_bind(crate::server_config::BindAddress::Tcp(addr))
                .with_invoker(Arc::new(Echo))
                .with_cancellation(cancel.clone());
            if with_red {
                builder = builder.with_red_metrics();
            }
            let app = builder.build().expect("build app");
            let task = tokio::spawn(async move { app.run().await });
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
            let mut stream = loop {
                match tokio::net::TcpStream::connect(addr).await {
                    Ok(stream) => break stream,
                    Err(error) => {
                        assert!(tokio::time::Instant::now() < deadline, "server at {addr} never listened: {error}");
                        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                    }
                }
            };
            stream
                .write_all(b"GET /other HTTP/1.1\r\nHost: api.test\r\nConnection: close\r\n\r\n")
                .await
                .expect("write request");
            let mut out = Vec::new();
            let _ = tokio::time::timeout(std::time::Duration::from_secs(5), stream.read_to_end(&mut out)).await;
            cancel.cancel();
            let _ = task.await;
            out
        };
        let bare_addr: std::net::SocketAddr = "127.0.0.1:0".parse().expect("loopback addr");
        let bare = AppBuilder::default()
            .with_mode(crate::server_config::StartMode::Serve)
            .with_bind(crate::server_config::BindAddress::Tcp(bare_addr))
            .with_invoker(Arc::new(Echo))
            .build()
            .expect("build bare app");
        assert!(!(bare.factory)().outcome_metrics_enabled(), "bare builder pipelines do not record outcomes");
        let before = orion_contracts::status_class_snapshot().success;
        let response = serve_once(true).await;
        assert!(String::from_utf8_lossy(&response).starts_with("HTTP/1.1 200"), "opted app serves");
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        while orion_contracts::status_class_snapshot().success <= before {
            assert!(tokio::time::Instant::now() < deadline, "opted app records its RED outcome");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    });
}
