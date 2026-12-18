//! Integration tests for structured logging, RED completeness, unified HTTP error counts, sub-millisecond sums, and registry caps.

#![cfg(all(feature = "resilience", feature = "h2c"))]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, DomainError, ErrorKind, LogLevel, LogSink,
    MAX_TOTAL_SERIES, InstrumentCatalog, OperationCall, OperationInvoker, OperationOutput,
    TraceContext,
};
use orion_facade::{AppBuilder, AppLogger, BindAddress, StartMode};
use orion_security::log::LogValue;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Debug)]
struct StatusInvoker;

impl OperationInvoker for StatusInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            if call.operation.contains("/fail") {
                return Err(DomainError::new(
                    ErrorKind::NotFound,
                    "ITEM_MISSING",
                    "missing item",
                ));
            }
            Ok(OperationOutput { status: 200, payload: call.payload, metadata: BTreeMap::new() })
        })
    }
}

#[derive(Default)]
struct RecordingSink {
    lines: Mutex<Vec<String>>,
    flushes: AtomicU64,
    closes: AtomicU64,
}

impl LogSink for RecordingSink {
    fn emit(&self, line: &str) {
        self.lines.lock().expect("sink lock").push(String::from(line));
    }

    fn flush(&self) {
        self.flushes.fetch_add(1, Ordering::Relaxed);
    }

    fn close(&self) {
        self.closes.fetch_add(1, Ordering::Relaxed);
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

#[derive(Clone, Default)]
struct TokioExec;

impl<Fut> hyper::rt::Executor<Fut> for TokioExec
where
    Fut: std::future::Future + Send + 'static,
    Fut::Output: Send + 'static,
{
    fn execute(&self, fut: Fut) {
        tokio::spawn(fut);
    }
}

struct TokioIoWrap(TcpStream);

impl hyper::rt::Read for TokioIoWrap {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        let limit = buf.remaining().min(4096);
        let mut tmp = [0_u8; 4096];
        let mut rb = tokio::io::ReadBuf::new(&mut tmp[..limit]);
        match std::pin::Pin::new(&mut self.0).poll_read(cx, &mut rb) {
            std::task::Poll::Ready(Ok(())) => {
                buf.put_slice(rb.filled());
                std::task::Poll::Ready(Ok(()))
            }
            std::task::Poll::Ready(Err(err)) => std::task::Poll::Ready(Err(err)),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

impl hyper::rt::Write for TokioIoWrap {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<Result<usize, std::io::Error>> {
        std::pin::Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        std::pin::Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

struct OwnedEmptyBody;

impl http_body::Body for OwnedEmptyBody {
    type Data = hyper::body::Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        std::task::Poll::Ready(None)
    }
}

#[test]
fn app_logger_filters_redacts_correlates_and_closes_on_shutdown() {
    let sink = Arc::new(RecordingSink::default());
    let trace = TraceContext::parse_traceparent(
        "00-4bf92f3577b34da6a03ce929d0e0e473-00f067aa0ba902b7-01",
    )
    .expect("valid traceparent");
    let logger_sink: Arc<dyn LogSink> = Arc::<RecordingSink>::clone(&sink);
    let logger = AppLogger::new(logger_sink, LogLevel::Warn)
        .with_target("orders.worker")
        .with_request_id("req-99")
        .with_trace(trace);

    logger.debug("ignored diagnostic", &[("user_email", LogValue::Text(String::from("a@b.test")))]);
    logger.info("ignored info", &[]);
    logger.error(
        "payment failed for alice@example.com",
        &[
            ("api_secret", LogValue::Text(String::from("top-secret-value"))),
            ("attempt", LogValue::Number(2)),
        ],
    );

    let lines = sink.lines.lock().expect("lines lock").clone();
    assert_eq!(lines.len(), 1, "only records at or above min_level emit: {lines:?}");
    let line = &lines[0];
    assert!(line.contains("timestamp_ms="), "timestamp emitted: {line}");
    assert!(line.contains("level=error"), "level emitted: {line}");
    assert!(line.contains("target=orders.worker"), "target emitted: {line}");
    assert!(line.contains("request_id=req-99"), "request_id correlated: {line}");
    assert!(line.contains("trace_id=4bf92f3577b34da6a03ce929d0e0e473"), "trace_id correlated: {line}");
    assert!(line.contains("span_id=00f067aa0ba902b7"), "span_id correlated: {line}");
    assert!(line.contains("attempt=2"), "numeric field preserved: {line}");
    assert!(!line.contains("alice@example.com"), "PII email redacted: {line}");
    assert!(!line.contains("top-secret-value"), "sensitive field masked: {line}");
    assert!(line.contains("[REDACTED]"), "redaction marker present: {line}");
    assert!(line.contains("***"), "secret mask present: {line}");

    runtime().block_on(async {
        let addr = ephemeral_addr().await;
        let app = AppBuilder::default()
            .with_mode(StartMode::Embedded)
            .with_bind(BindAddress::Tcp(addr))
            .with_invoker(Arc::new(StatusInvoker))
            .with_app_logger(logger)
            .build()
            .expect("build embedded app with logger");
        app.run().await.expect("embedded app shuts down");
    });
    assert_eq!(sink.flushes.load(Ordering::Relaxed), 1, "logger flushed on shutdown");
    assert_eq!(sink.closes.load(Ordering::Relaxed), 1, "logger closed on shutdown");
}

#[test]
fn http_and_h2c_outcomes_feed_complete_red_errors_and_microseconds() {
    let custom_registry = InstrumentCatalog::new();
    let hist = custom_registry
        .histogram(
            "op_latency_seconds",
            "Latency",
            orion_contracts::observe::DurationBuckets::standard(),
        )
        .expect("histogram");
    hist.record_duration(Duration::from_micros(500));
    let prom_custom = custom_registry.render_prometheus();
    assert!(
        prom_custom.contains("op_latency_seconds_sum 0.0005\n"),
        "custom histogram retains microsecond sum: {prom_custom}"
    );

    let before_snap = orion_contracts::red_snapshot();
    let before_errors = orion_contracts::http_errors_total();
    let before_hist_us = orion_contracts::duration_histogram_snapshot().sum_us;

    let _ = orion_contracts::record_red_micros(200, 500);
    assert!(
        orion_contracts::duration_histogram_snapshot().sum_us >= before_hist_us + 500,
        "sub-millisecond global sum_us advances without truncating to zero"
    );
    let global_prom = orion_contracts::render_prometheus_text_with_status_classes(
        &orion_contracts::red_snapshot(),
        &orion_contracts::status_class_snapshot(),
    );
    assert!(
        !global_prom.contains("orion_http_request_duration_seconds_sum 0\n"),
        "global histogram sum is non-zero after sub-millisecond sample: {global_prom}"
    );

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
                .with_invoker(Arc::new(StatusInvoker))
                .with_red_metrics()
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
        let server = server_task.expect("public server binds");

        let ok_res = http_get_stream(first_stream.expect("first stream"), "/ok", &[]).await;
        assert!(ok_res.starts_with("HTTP/1.1 200"), "ok response: {ok_res}");
        let err_res = http_get(public_addr, "/fail", &[]).await;
        assert!(err_res.starts_with("HTTP/1.1 404"), "fail response: {err_res}");
        let bad_res = http_get(public_addr, "/ok", &[("X-Bidi", "val\u{202e}")]).await;
        assert!(
            bad_res.starts_with("HTTP/1.1 400") || bad_res.starts_with("HTTP/1.1 422"),
            "pre-dispatch reject status: {bad_res}"
        );

        let h2_stream = TcpStream::connect(public_addr).await.expect("h2c tcp connect");
        let (mut sender, conn) = hyper::client::conn::http2::Builder::new(TokioExec)
            .handshake::<_, OwnedEmptyBody>(TokioIoWrap(h2_stream))
            .await
            .expect("h2c handshake");
        let conn_task = tokio::spawn(conn);
        let req = hyper::Request::builder()
            .method("GET")
            .uri("/fail")
            .body(OwnedEmptyBody)
            .expect("build h2c req");
        let h2_resp = sender.send_request(req).await.expect("h2c response");
        assert_eq!(h2_resp.status().as_u16(), 404, "h2c 404 recorded");
        drop(sender);
        let _ = conn_task.await;

        cancel_token.cancel();
        let _ = server.await;
    });

    let after_snap = orion_contracts::red_snapshot();
    let after_errors = orion_contracts::http_errors_total();
    assert!(
        after_snap.requests >= before_snap.requests + 5,
        "every HTTP/1.1, pre-dispatch reject, and h2c request incremented global RED requests"
    );
    assert!(
        after_errors >= before_errors + 3,
        "4xx responses across HTTP/1.1 and h2c incremented unified orion_http_errors_total"
    );
}

#[test]
fn metrics_registry_enforces_global_series_cap_while_allowing_existing_lookups() {
    const { assert!(MAX_TOTAL_SERIES >= 1024); }
    let registry = InstrumentCatalog::with_max_total_series(3);
    let c1 = registry.counter_labeled("req_total", "Total", &[("route", "/a")]).expect("series 1");
    c1.inc();
    let c2 = registry.counter_labeled("req_total", "Total", &[("route", "/b")]).expect("series 2");
    let _g1 = registry.gauge("active_jobs", "Jobs").expect("series 3");
    assert_eq!(registry.total_series(), 3, "three distinct series registered");

    let lookup = registry
        .counter_labeled("req_total", "Total", &[("route", "/a")])
        .expect("existing series lookup succeeds at capacity");
    assert_eq!(lookup.value(), 1, "lookup returns existing counter handle");
    assert_eq!(c2.value(), 0, "second counter handle valid");

    let overflow = registry
        .counter("fourth_metric", "Exceeds global limit")
        .expect_err("fourth series rejected at global cap");
    assert_eq!(overflow.code(), "METRICS_REGISTRY_CAPACITY", "stable capacity error code");
}

#[test]
fn app_logger_json_output_format_emits_single_line_object() {
    use orion_facade::LogOutputFormat;

    let sink = Arc::new(RecordingSink::default());
    let logger_sink: Arc<dyn LogSink> = Arc::<RecordingSink>::clone(&sink);
    let json_logger = AppLogger::new(logger_sink, LogLevel::Info)
        .with_output_format(LogOutputFormat::Json)
        .with_target("orders.worker");
    assert_eq!(json_logger.output_format(), LogOutputFormat::Json);
    json_logger.info("created", &[("order_id", LogValue::Number(7))]);
    let lines = sink.lines.lock().expect("sink lock");
    assert_eq!(lines.len(), 1, "one record emitted: {lines:?}");
    let line = &lines[0];
    assert!(line.starts_with('{') && line.ends_with('}'), "json object: {line}");
    assert!(line.contains("\"level\":\"info\""), "level field: {line}");
    assert!(line.contains("\"target\":\"orders.worker\""), "target field: {line}");
    assert!(line.contains("\"message\":\"created\""), "message field: {line}");
    assert!(line.contains("\"order_id\":7"), "typed field: {line}");

    let plain_sink = Arc::new(RecordingSink::default());
    let plain_logger_sink: Arc<dyn LogSink> = Arc::<RecordingSink>::clone(&plain_sink);
    let plain_logger = AppLogger::new(plain_logger_sink, LogLevel::Info);
    assert_eq!(plain_logger.output_format(), LogOutputFormat::KeyValue);
    plain_logger.info("created", &[("order_id", LogValue::Number(7))]);
    let plain_lines = plain_sink.lines.lock().expect("sink lock");
    assert!(plain_lines[0].contains("order_id=7"), "key-value stays default: {:?}", plain_lines[0]);
}
