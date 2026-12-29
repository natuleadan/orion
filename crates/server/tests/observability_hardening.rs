//! End-to-end observability hardening tests: OTLP/HTTP retry, `partialSuccess`
//! accounting, anti-reentrancy scope, and unified canary secret non-leakage.

#![cfg(feature = "outbound-http")]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use orion_client::client::{ClientTlsConfig, OutboundHttpClient};
use orion_codec::{ConfigIssue, ConfigOrigin, ConfigReport};
use orion_contracts::{DomainError, ErrorKind, LogSink, Redacted};
use orion_runtime::RingLogSink;
use orion_security::SsrfPolicy;
use orion_security::log::{LogValue, format_typed_log, format_typed_log_json, redact_secrets};
use orion_server::observability::{OtlpHttpSink, TelemetryExportScope};
use orion_transport_rest::error::RestError;

fn spawn_sequence_collector(responses: Vec<&'static str>) -> (String, Arc<AtomicUsize>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral collector");
    let addr = listener.local_addr().expect("local addr");
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);
    let handle = thread::spawn(move || {
        let _ = listener.set_nonblocking(true);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        for raw_resp in responses {
            let mut stream = loop {
                match listener.accept() {
                    Ok((s, _)) => break s,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if std::time::Instant::now() >= deadline {
                            return;
                        }
                        thread::yield_now();
                    }
                    Err(_) => return,
                }
            };
            let _ = stream.set_nonblocking(false);
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut buf = [0_u8; 4096];
            let _ = stream.read(&mut buf);
            hits_bg.fetch_add(1, Ordering::AcqRel);
            let _ = stream.write_all(raw_resp.as_bytes());
            let _ = stream.flush();
        }
    });
    (format!("http://{addr}/v1/traces"), hits, handle)
}

fn loopback_client() -> OutboundHttpClient {
    let ssrf = SsrfPolicy {
        allow_plain_http: true,
        allow_loopback: true,
        allow_private_ips: true,
    };
    OutboundHttpClient::new(ssrf, ClientTlsConfig::default())
}

#[test]
fn otlp_http_retries_429_counts_partial_success_and_blocks_reentrancy() {
    // 1. 429 with Retry-After: 0 -> retried -> 200 with partialSuccess rejectedSpans="3" (never retried).
    let (url, hits, handle) = spawn_sequence_collector(vec![
        "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 40\r\nConnection: close\r\n\r\n{\"partialSuccess\":{\"rejectedSpans\":\"3\"}}",
    ]);
    let sink = OtlpHttpSink::new(loopback_client(), &url).with_retry(2, 0);
    sink.emit(r#"{"resourceSpans":[]}"#);
    handle.join().expect("collector thread");
    assert_eq!(hits.load(Ordering::Acquire), 2, "retried 429 once, did not retry 200");
    assert_eq!(sink.failures(), 3, "partialSuccess rejectedSpans added to failures");

    // 2. Terminal 400 fails immediately without retry.
    let (url_400, hits_400, handle_400) = spawn_sequence_collector(vec![
        "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    ]);
    let sink_400 = OtlpHttpSink::new(loopback_client(), &url_400).with_retry(3, 0);
    sink_400.emit(r#"{"resourceSpans":[]}"#);
    handle_400.join().expect("400 thread");
    assert_eq!(hits_400.load(Ordering::Acquire), 1, "400 is terminal, zero retries");
    assert_eq!(sink_400.failures(), 1);

    // 3. Re-entrant emit inside active TelemetryExportScope drops immediately.
    let _scope = TelemetryExportScope::try_enter().expect("enter scope");
    sink_400.emit(r#"{"resourceSpans":[]}"#);
    assert_eq!(sink_400.reentrant_drops(), 1);
}

#[test]
fn canary_secret_never_leaks_across_config_log_otlp_or_http_problem() {
    let canary = "sk_live_canary_9876543210";
    let bearer_canary = format!("Bearer {canary}");
    let redacted_box = Redacted::new(String::from(canary));

    // 1. Redacted<T> Debug & Display + ConfigReport
    let mut report = ConfigReport::new();
    report.push(ConfigIssue {
        key: String::from("db_password"),
        origin: ConfigOrigin::Env(String::from("APP_DB_PASSWORD")),
        code: "INVALID_SECRET",
        reason: format!("invalid secret format: {redacted_box}"),
    });
    let cfg_dump = format!("{report:?} {redacted_box:?} {redacted_box}");
    assert!(!cfg_dump.contains(canary), "config leaked canary: {cfg_dump}");

    // 2. Log sinks (KV, JSON, and redact_secrets)
    let ring = Arc::new(RingLogSink::new(16));
    ring.emit(&format_typed_log(&[
        ("api_key", LogValue::Text(String::from(canary))),
        ("note", LogValue::Text(redact_secrets(&format!("auth={bearer_canary} password={canary}")))),
    ]));
    ring.emit(&format_typed_log_json(&[
        ("authorization", LogValue::Text(bearer_canary.clone())),
    ]));
    for line in ring.snapshot() {
        assert!(!line.contains(canary), "log leaked canary: {line}");
    }

    // 3. OtlpHttpSink Debug with Redacted auth header
    let http_sink = OtlpHttpSink::new(loopback_client(), "http://127.0.0.1:4318/v1/traces")
        .with_header("authorization", &bearer_canary);
    let sink_dbg = format!("{http_sink:?}");
    assert!(!sink_dbg.contains(canary), "OtlpHttpSink Debug leaked canary: {sink_dbg}");

    // 4. HTTP Problem detail redacted before emission
    let scrubbed_msg = redact_secrets(&format!("rejected {bearer_canary}"));
    assert!(!scrubbed_msg.contains(canary), "scrubbed detail leaked canary: {scrubbed_msg}");
    let problem = RestError::from(DomainError::new(
        ErrorKind::Unauthorized,
        "AUTH_FAILED",
        "authentication failed",
    ));
    let problem_json = problem.to_problem_json();
    assert!(!problem_json.contains(canary), "Problem JSON leaked canary: {problem_json}");
}
