#![cfg(feature = "resilience")]
#![allow(missing_docs, reason = "integration test")]

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, DomainError, LogLevel, LogSink,
    OperationCall, OperationInvoker, OperationOutput, RedMetrics, TraceContext,
    metrics_slo::error_budget,
    observe::{ExportOutcome, FinishedSpan, FinishedSpanAttributeValue, SpanExporter, TraceState},
};
use orion_server::observability::OtlpHttpSink;
use orion_client::{ClientTlsConfig, OutboundHttpClient}; use orion_server::{AppBuilder, AppLogger, BindAddress, SpanRuntime, export_user_span, user_span};
use orion_security::SsrfPolicy;
use orion_security::log::{LogValue, format_structured_log};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

#[derive(Default)]
struct MemoryLogSink {
    lines: Mutex<Vec<String>>,
}

impl LogSink for MemoryLogSink {
    fn emit(&self, line: &str) {
        if let Ok(mut guard) = self.lines.lock() {
            guard.push(String::from(line));
        }
    }
}

fn spawn_otlp_collector() -> (u16, std::sync::mpsc::Receiver<String>, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind otlp loopback");
    let port = listener.local_addr().expect("addr").port();
    let (tx, rx) = std::sync::mpsc::channel();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept otlp");
        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
        let mut buf = [0_u8; 4096];
        let mut raw = Vec::new();
        loop {
            match stream.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    raw.extend_from_slice(&buf[..n]);
                    let txt = String::from_utf8_lossy(&raw);
                    if let Some((head, body)) = txt.split_once("\r\n\r\n") {
                        let cl = head
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())?
                            })
                            .unwrap_or(0);
                        if body.len() >= cl {
                            break;
                        }
                    }
                }
            }
        }
        let _ = tx.send(String::from_utf8_lossy(&raw).into_owned());
        let _ = stream.write_all(
            b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}",
        );
    });
    (port, rx, handle)
}

#[test]
fn slo_error_budget_handles_zero_traffic_exhaustion_and_counter_rollback() {
    let empty = RedMetrics::new().snapshot();
    assert!(error_budget(&empty, &empty, 10).is_none());

    let before_m = RedMetrics::new();
    for _ in 0..10 {
        before_m.record(200, 1);
    }
    let before = before_m.snapshot();
    let rolled_back = RedMetrics::new().snapshot();
    assert!(error_budget(&before, &rolled_back, 10).is_none());

    let healthy_m = RedMetrics::new();
    for _ in 0..999 {
        healthy_m.record(200, 1);
    }
    healthy_m.record(500, 1);
    let healthy = error_budget(&empty, &healthy_m.snapshot(), 10).expect("healthy budget");
    assert!(healthy.remaining_errors > 0);
    assert!(!healthy.exhausted);

    let exhausted_m = RedMetrics::new();
    for _ in 0..975 {
        exhausted_m.record(200, 1);
    }
    for _ in 0..25 {
        exhausted_m.record(500, 1);
    }
    let exhausted = error_budget(&empty, &exhausted_m.snapshot(), 10).expect("exhausted budget");
    assert!(exhausted.remaining_errors < 0);
    assert!(exhausted.exhausted);
}

struct LoopbackOtlpExporter(Arc<OtlpHttpSink>);
impl SpanExporter for LoopbackOtlpExporter {
    fn export(
        &self,
        spans: &[FinishedSpan],
        _state: Option<&TraceState<'_>>,
    ) -> Result<ExportOutcome, DomainError> {
        for span in spans {
            let mut hex = String::with_capacity(32);
            for byte in span.context.trace_id {
                use core::fmt::Write as _;
                let _ = write!(hex, "{byte:02x}");
            }
            let json = format!(
                "{{\"resourceSpans\":[{{\"scopeSpans\":[{{\"spans\":[{{\"traceId\":\"{hex}\",\"name\":\"{}\"}}]}}]}}]}}",
                span.name
            );
            self.0.emit(&json);
        }
        Ok(ExportOutcome::Accepted)
    }
}

struct ApmInvoker {
    logger: Arc<AppLogger>,
    spans: Arc<SpanRuntime>,
}

impl OperationInvoker for ApmInvoker {
    fn invoke<'a>(
        &'a self,
        ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        let logger = Arc::clone(&self.logger);
        let spans = Arc::clone(&self.spans);
        Box::pin(async move {
            let trace = TraceContext {
                trace_id: *ctx.correlation_id().get().as_bytes(),
                span_id: [1; 8],
            };
            let scoped = logger.with_trace(trace);
            scoped.info(
                "apm_ok",
                &[("note", LogValue::Text(String::from("safe\r\n\x1b[31mred")))],
            );
            let span = user_span(&trace, "apm_handler", 0, 1_000_000, 200, 7)
                .with_attribute("component", FinishedSpanAttributeValue::Text("apm-test"));
            export_user_span(&spans, span);
            Ok(OperationOutput {
                status: 200,
                payload: b"apm-ok".to_vec(),
                metadata: BTreeMap::new(),
            })
        })
    }
}

#[tokio::test]
async fn apm_correlates_trace_log_redaction_and_otlp_loopback_without_external_network() {
    let (otlp_port, otlp_rx, otlp_handle) = spawn_otlp_collector();
    let ssrf = SsrfPolicy {
        allow_plain_http: true,
        allow_loopback: true,
        allow_private_ips: true,
    };
    let client = OutboundHttpClient::new(ssrf, ClientTlsConfig::default());
    let otlp_sink = Arc::new(OtlpHttpSink::new(
        client,
        format!("http://127.0.0.1:{otlp_port}/v1/traces"),
    ));
    let span_runtime = Arc::new(SpanRuntime::all(Arc::new(LoopbackOtlpExporter(otlp_sink))));
    let log_sink = Arc::new(MemoryLogSink::default());
    let cloned_sink = Arc::clone(&log_sink);
    let sink: Arc<dyn LogSink> = cloned_sink;
    let logger = Arc::new(AppLogger::new(sink, LogLevel::Info));

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind app");
    let addr = listener.local_addr().expect("addr");
    drop(listener);

    let cancel = CancellationToken::new();
    let app = AppBuilder::new()
        .with_bind(BindAddress::Tcp(addr))
        .with_invoker(Arc::new(ApmInvoker {
            logger: Arc::clone(&logger),
            spans: Arc::clone(&span_runtime),
        }))
        .with_cancellation(cancel.clone())
        .build()
        .expect("build");
    let server = tokio::spawn(async move { app.run().await });
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;

    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream
        .write_all(
            b"GET /orders?token=secret-tok HTTP/1.1\r\nhost: localhost\r\ntraceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba9027b-01\r\nconnection: close\r\n\r\n",
        )
        .await
        .expect("write");
    let mut resp_buf = Vec::new();
    stream.read_to_end(&mut resp_buf).await.expect("read");
    let resp = String::from_utf8_lossy(&resp_buf);
    assert!(resp.contains("HTTP/1.1 200 OK"), "{resp}");

    let otlp_req = otlp_rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .expect("otlp collector request");
    assert!(otlp_req.contains("POST /v1/traces"), "{otlp_req}");
    assert!(otlp_req.contains("4bf92f3577b34da6a3ce929d0e0e4736"), "{otlp_req}");

    {
        let logs = log_sink.lines.lock().expect("logs");
        assert_eq!(logs.len(), 1);
        assert!(logs[0].contains("4bf92f3577b34da6a3ce929d0e0e4736"), "{}", logs[0]);
        assert!(!logs[0].contains('\x1b'), "ANSI escape must be stripped");
    }

    let forged = format_structured_log(&[("msg", "msg\r\ninjected"), ("api_secret", "raw-secret")]);
    assert!(!forged.contains('\n'));
    assert!(!forged.contains("raw-secret"));

    cancel.cancel();
    let _ = server.await;
    let _ = otlp_handle.join();
}
