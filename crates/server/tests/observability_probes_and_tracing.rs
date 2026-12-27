//! Integration tests for registered health probes, bidirectional W3C trace sampling, access-log timestamps, and exporter lifecycle.

#![cfg(feature = "resilience")]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use orion_contracts::observe::{ExportOutcome, FinishedSpan, SpanExporter, TraceState};
use orion_contracts::{
    AccessLogMode, BoxFuture, CallContext, CancellationToken, DomainError, ErrorKind, LogSink,
    OperationCall, OperationInvoker, OperationOutput, SampleRate, TraceContext,
};
use orion_server::observability::{
    CgroupMemoryIndicator, PoolHealthProbe, ProcessLivenessIndicator, SpanRuntime,
};
use orion_client::{ClientTlsConfig, OutboundHttpClient}; use orion_server::{AppBuilder, BindAddress, ProviderVitals};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Debug)]
struct OkInvoker;

impl OperationInvoker for OkInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            Ok(OperationOutput { status: 200, payload: call.payload, metadata: BTreeMap::new() })
        })
    }
}

#[derive(Default)]
struct RecordingSink {
    lines: Mutex<Vec<String>>,
}

impl LogSink for RecordingSink {
    fn emit(&self, line: &str) {
        self.lines.lock().expect("sink lock").push(String::from(line));
    }
}

struct TrackingExporter {
    exported: Mutex<Vec<FinishedSpan>>,
    shutdowns: AtomicU64,
    fail_mode: bool,
}

impl TrackingExporter {
    fn accepting() -> Self {
        Self { exported: Mutex::new(Vec::new()), shutdowns: AtomicU64::new(0), fail_mode: false }
    }

    fn failing() -> Self {
        Self { exported: Mutex::new(Vec::new()), shutdowns: AtomicU64::new(0), fail_mode: true }
    }
}

impl SpanExporter for TrackingExporter {
    fn export(
        &self,
        spans: &[FinishedSpan],
        _state: Option<&TraceState<'_>>,
    ) -> Result<ExportOutcome, DomainError> {
        if self.fail_mode {
            return Ok(ExportOutcome::Rejected);
        }
        let mut guard = self.exported.lock().map_err(|_poisoned| {
            DomainError::new(ErrorKind::Internal, "EXPORTER_LOCK", "spans lock poisoned")
        })?;
        guard.extend_from_slice(spans);
        Ok(ExportOutcome::Accepted)
    }

    fn shutdown(&self) -> Result<(), DomainError> {
        self.shutdowns.fetch_add(1, Ordering::Relaxed);
        if self.fail_mode {
            return Err(DomainError::new(ErrorKind::Unavailable, "SHUTDOWN_FAILED", "refused"));
        }
        Ok(())
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime")
}

async fn ephemeral_addr() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ephemeral");
    listener.local_addr().expect("local addr")
}

async fn connect_until_ready(
    addr: SocketAddr,
    task: &tokio::task::JoinHandle<Result<(), DomainError>>,
) -> Option<TcpStream> {
    for _ in 0..80 {
        match TcpStream::connect(addr).await {
            Ok(stream) => return Some(stream),
            Err(_) if task.is_finished() => return None,
            Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
        }
    }
    None
}

async fn http_get_stream(mut stream: TcpStream, path: &str, headers: &[(&str, &str)]) -> String {
    let mut raw = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n");
    for (name, value) in headers {
        raw.push_str(name);
        raw.push_str(": ");
        raw.push_str(value);
        raw.push_str("\r\n");
    }
    raw.push_str("Connection: close\r\n\r\n");
    stream.write_all(raw.as_bytes()).await.expect("write request");
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut out))
        .await
        .expect("response timeout")
        .expect("read response");
    String::from_utf8_lossy(&out).into_owned()
}

async fn http_get(addr: SocketAddr, path: &str, headers: &[(&str, &str)]) -> String {
    let mut stream = None;
    for _ in 0..60 {
        if let Ok(connected) = TcpStream::connect(addr).await {
            stream = Some(connected);
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    http_get_stream(stream.expect("connect listener"), path, headers).await
}

#[test]
fn health_probes_serve_live_ready_and_health_on_admin_listener() {
    runtime().block_on(async {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos());
        let cgroup_path =
            std::env::temp_dir().join(format!("orion-probe-cgroup-{}-{unique}", std::process::id()));
        std::fs::write(&cgroup_path, "1073741824\n").expect("write cgroup fixture");

        let probe_token = CancellationToken::new();
        let pool_health = Arc::new(ProviderVitals::new());
        for _ in 0..10 {
            pool_health.record_construct();
        }

        let liveness: Arc<dyn orion_contracts::HealthProbe + Send + Sync> =
            Arc::new(ProcessLivenessIndicator::new(probe_token.clone()));
        let readiness_pool: Arc<dyn orion_contracts::HealthProbe + Send + Sync> =
            Arc::new(PoolHealthProbe::new(Arc::clone(&pool_health)));
        let readiness_mem: Arc<dyn orion_contracts::HealthProbe + Send + Sync> =
            Arc::new(CgroupMemoryIndicator::new(&cgroup_path));

        let mut admin_addr = SocketAddr::from(([127, 0, 0, 1], 0));
        let mut first_stream = None;
        let mut cancel_token = CancellationToken::new();
        let mut server_task = None;
        for _ in 0..20 {
            let public_addr = ephemeral_addr().await;
            let candidate_admin = ephemeral_addr().await;
            let token = CancellationToken::new();
            let app = AppBuilder::default()
                .with_bind(BindAddress::Tcp(public_addr))
                .with_admin_bind(candidate_admin)
                .with_invoker(Arc::new(OkInvoker))
                .with_cancellation(token.clone())
                .with_health_probe("process", Arc::clone(&liveness))
                .with_health_probe("pool", Arc::clone(&readiness_pool))
                .with_health_probe("memory", Arc::clone(&readiness_mem))
                .build()
                .expect("build app with indicators");
            let task = tokio::spawn(async move { app.run().await });
            if let Some(first_conn) = connect_until_ready(candidate_admin, &task).await {
                first_stream = Some(first_conn);
                admin_addr = candidate_admin;
                cancel_token = token;
                server_task = Some(task);
                break;
            }
            token.cancel();
            let _ = task.await;
        }
        let server = server_task.expect("admin listener binds");

        let ready_ok = http_get_stream(first_stream.expect("ready stream"), "/_ready", &[]).await;
        assert!(ready_ok.starts_with("HTTP/1.1 200"), "healthy pool serves 200: {ready_ok}");
        assert!(ready_ok.contains("memory=ok"), "cgroup indicator included: {ready_ok}");

        for _ in 0..6 {
            pool_health.record_error("sustained faults");
        }
        let ready_degraded = http_get(admin_addr, "/_ready", &[]).await;
        assert!(
            ready_degraded.starts_with("HTTP/1.1 503") || ready_degraded.starts_with("HTTP/1.1 207"),
            "degraded/saturated pool shifts /_ready away from 200: {ready_degraded}"
        );
        assert!(ready_degraded.contains("pool="), "pool indicator rendered: {ready_degraded}");

        let health = http_get(admin_addr, "/_health", &[]).await;
        assert!(health.contains("live:") && health.contains("|ready:"), "combined /_health rendered: {health}");

        probe_token.cancel();
        let live_degraded = http_get(admin_addr, "/_live", &[]).await;
        assert!(
            live_degraded.starts_with("HTTP/1.1 207"),
            "cancelled liveness indicator degrades /_live: {live_degraded}"
        );

        cancel_token.cancel();
        let _ = server.await;
        let _ = std::fs::remove_file(&cgroup_path);
    });
}

#[test]
fn w3c_sampled_bidirectional_unique_outbound_ids_and_unclustered_sampling() {
    let unsampled = "00-4bf92f3577b34da6a03ce929d0e0e473-00f067aa0ba902b7-00";
    let sampled = "00-4bf92f3577b34da6a03ce929d0e0e473-00f067aa0ba902b7-01";
    assert_eq!(TraceContext::is_sampled_traceparent(unsampled), Some(false), "unsampled parsed");
    assert_eq!(TraceContext::is_sampled_traceparent(sampled), Some(true), "sampled parsed");

    let child_unsampled = OutboundHttpClient::child_traceparent(unsampled, "req-1").expect("child");
    assert!(child_unsampled.ends_with("-00"), "unsampled parent flag preserved outbound: {child_unsampled}");
    assert_ne!(child_unsampled, unsampled, "child span id differs from parent");

    let child_sampled = OutboundHttpClient::child_traceparent(sampled, "req-1").expect("child");
    assert!(child_sampled.ends_with("-01"), "sampled parent flag preserved outbound: {child_sampled}");

    let hop_a = OutboundHttpClient::next_child_traceparent(sampled, "shared-id").expect("hop a");
    let hop_b = OutboundHttpClient::next_child_traceparent(sampled, "shared-id").expect("hop b");
    assert_ne!(hop_a, hop_b, "sequential outbound hops with shared request id get distinct span ids");

    let client = OutboundHttpClient::new(orion_security::SsrfPolicy::default(), ClientTlsConfig::default())
        .with_parent_traceparent(Some(String::from(sampled)), None);
    let call_a = OperationCall { operation: String::from("http://example.test/a"), payload: Vec::new(), metadata: BTreeMap::new() };
    let call_b = OperationCall { operation: String::from("http://example.test/b"), payload: Vec::new(), metadata: BTreeMap::new() };
    let h_a = client.outbound_headers(&call_a).expect("headers a");
    let h_b = client.outbound_headers(&call_b).expect("headers b");
    let id_a = h_a.get("x-request-id").expect("auto request id a");
    let id_b = h_b.get("x-request-id").expect("auto request id b");
    assert_ne!(id_a, "orion-00000000000000000000000000000000", "auto request id is never constant zeros");
    assert_ne!(id_a, id_b, "consecutive calls get distinct request ids");
    assert_ne!(h_a.get("traceparent"), h_b.get("traceparent"), "consecutive calls get distinct span ids");

    let rate = SampleRate::new(500_000).expect("50% rate");
    let sampled_count = (1_u64..=200).filter(|seed| rate.should_sample_mixed(*seed)).count();
    assert!(
        (60..=140).contains(&sampled_count),
        "mixed sampling spreads sequential seeds near 50% (got {sampled_count}/200)"
    );

    let exporter = Arc::new(TrackingExporter::accepting());
    let span_exporter: Arc<dyn SpanExporter + Send + Sync> = Arc::<TrackingExporter>::clone(&exporter);
    runtime().block_on(async {
        let mut public_addr = SocketAddr::from(([127, 0, 0, 1], 0));
        let mut first_stream = None;
        let mut cancel_token = CancellationToken::new();
        let mut server_task = None;
        for _ in 0..20 {
            let candidate = ephemeral_addr().await;
            let token = CancellationToken::new();
            let app = AppBuilder::default()
                .with_bind(BindAddress::Tcp(candidate))
                .with_invoker(Arc::new(OkInvoker))
                .with_span_exporter_sampled(
                    Arc::clone(&span_exporter),
                    SampleRate::new(100).expect("low fallback rate"),
                )
                .with_cancellation(token.clone())
                .build()
                .expect("build server");
            let task = tokio::spawn(async move { app.run().await });
            if let Some(conn) = connect_until_ready(candidate, &task).await {
                first_stream = Some(conn);
                public_addr = candidate;
                cancel_token = token;
                server_task = Some(task);
                break;
            }
            token.cancel();
            let _ = task.await;
        }
        let server = server_task.expect("server binds");
        let _ = http_get_stream(first_stream.expect("stream"), "/ok", &[("traceparent", unsampled)]).await;
        let _ = http_get(public_addr, "/ok", &[("traceparent", sampled)]).await;
        cancel_token.cancel();
        let _ = server.await;
    });
    let captured = exporter.exported.lock().expect("exported lock").clone();
    assert_eq!(captured.len(), 1, "only -01 sampled inbound trace exports a server span: {captured:?}");
}

#[test]
fn access_log_timestamp_and_span_exporter_shutdown_and_failure_counter() {
    let sink = Arc::new(RecordingSink::default());
    let sink_dyn: Arc<dyn LogSink> = Arc::<RecordingSink>::clone(&sink);
    let exporter = Arc::new(TrackingExporter::accepting());
    let exporter_dyn: Arc<dyn SpanExporter + Send + Sync> = Arc::<TrackingExporter>::clone(&exporter);
    runtime().block_on(async {
        let mut first_stream = None;
        let mut cancel_token = CancellationToken::new();
        let mut server_task = None;
        for _ in 0..20 {
            let candidate = ephemeral_addr().await;
            let token = CancellationToken::new();
            let app = AppBuilder::default()
                .with_bind(BindAddress::Tcp(candidate))
                .with_invoker(Arc::new(OkInvoker))
                .with_access_log(Arc::clone(&sink_dyn), AccessLogMode::All)
                .with_span_exporter(Arc::clone(&exporter_dyn))
                .with_cancellation(token.clone())
                .build()
                .expect("build server");
            let task = tokio::spawn(async move { app.run().await });
            if let Some(conn) = connect_until_ready(candidate, &task).await {
                first_stream = Some(conn);
                cancel_token = token;
                server_task = Some(task);
                break;
            }
            token.cancel();
            let _ = task.await;
        }
        let server = server_task.expect("server binds");
        let _ = http_get_stream(first_stream.expect("stream"), "/ok", &[]).await;
        cancel_token.cancel();
        let _ = server.await;
    });

    let lines = sink.lines.lock().expect("lines lock").clone();
    assert_eq!(lines.len(), 1, "access log emits one line: {lines:?}");
    let ts_part = lines[0]
        .split_whitespace()
        .find(|tok| tok.starts_with("timestamp_ms="))
        .expect("timestamp_ms field emitted");
    let ts: i64 = ts_part.trim_start_matches("timestamp_ms=").parse().expect("numeric timestamp_ms");
    assert!(ts > 0, "access log timestamp_ms is positive: {ts}");
    assert_eq!(exporter.shutdowns.load(Ordering::Relaxed), 1, "App::run invokes SpanExporter::shutdown()");

    let failing_exporter: Arc<dyn SpanExporter + Send + Sync> = Arc::new(TrackingExporter::failing());
    let pre_rt = SpanRuntime::all(Arc::clone(&failing_exporter));
    let parent = TraceContext::parse_traceparent(
        "00-4bf92f3577b34da6a03ce929d0e0e473-00f067aa0ba902b7-01",
    )
    .expect("parent");
    orion_server::export_user_span(&pre_rt, orion_server::user_span(&parent, "fail.op", 0, 1_000, 500, 9));
    assert_eq!(pre_rt.export_failures(), 1, "rejected export increments failure counter");

    runtime().block_on(async {
        let mut pub_addr = SocketAddr::from(([127, 0, 0, 1], 0));
        let mut admin_addr = SocketAddr::from(([127, 0, 0, 1], 0));
        let mut first_admin = None;
        let mut cancel_token = CancellationToken::new();
        let mut server_task = None;
        for _ in 0..20 {
            let public_addr = ephemeral_addr().await;
            let candidate_admin = ephemeral_addr().await;
            let token = CancellationToken::new();
            let app = AppBuilder::default()
                .with_bind(BindAddress::Tcp(public_addr))
                .with_admin_bind(candidate_admin)
                .with_invoker(Arc::new(OkInvoker))
                .with_span_exporter(Arc::clone(&failing_exporter))
                .with_cancellation(token.clone())
                .build()
                .expect("build failing exporter server");
            let task = tokio::spawn(async move { app.run().await });
            if let Some(conn) = connect_until_ready(candidate_admin, &task).await {
                first_admin = Some(conn);
                pub_addr = public_addr;
                admin_addr = candidate_admin;
                cancel_token = token;
                server_task = Some(task);
                break;
            }
            token.cancel();
            let _ = task.await;
        }
        let server = server_task.expect("admin binds");
        drop(first_admin);
        let _ = http_get(pub_addr, "/ok", &[]).await;
        let metrics = http_get(admin_addr, "/metrics", &[]).await;
        assert!(
            metrics.contains("# TYPE orion_span_export_failures_total counter"),
            "export failures metric advertised on /metrics: {metrics}"
        );
        assert!(
            metrics.contains("orion_span_export_failures_total 1\n"),
            "rejected server span incremented export failures metric to 1: {metrics}"
        );
        cancel_token.cancel();
        let _ = server.await;
    });
}
