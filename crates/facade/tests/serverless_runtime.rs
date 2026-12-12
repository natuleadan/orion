//! Vendor-neutral serverless runtime HTTP polling loop against a fake loopback server.

#![cfg(feature = "serverless")]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::sync::{Arc, Mutex};

use orion_contracts::{
    BoxFuture, CallContext, DomainError, OperationCall, OperationInvoker, OperationOutput,
};
use orion_facade::ProtocolMux;
use orion_facade::serverless::{ServerlessApp, ServerlessRequest};
use orion_facade::serverless_runtime::ServerlessRuntimeConfig;

#[derive(Debug)]
struct Echo;

impl OperationInvoker for Echo {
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

#[derive(Debug)]
struct SrvMeta;

impl orion_facade::mux::HttpProtocolAdapter for SrvMeta {
    fn name(&self) -> &'static str {
        "srv-meta"
    }
    fn matches_http(
        &self,
        method: &str,
        path: &str,
        _upgrade: Option<&str>,
    ) -> orion_facade::mux::MatchPriority {
        if method == "GET" && path == "/srv/widget" {
            orion_facade::mux::MatchPriority::Dedicated
        } else {
            orion_facade::mux::MatchPriority::NoMatch
        }
    }
    fn routes_metadata(&self) -> &'static [(&'static str, &'static str)] {
        &[("GET", "/srv/{id}")]
    }
}

fn app() -> ServerlessApp {
    let mut mux = ProtocolMux::new();
    mux.register_http(Box::new(SrvMeta));
    ServerlessApp::new(mux, Arc::new(Echo), Arc::new(orion_facade::Pipeline::new))
}

/// Serves `responses` (one per accepted request) on a loopback
/// listener and records every request head line, full head, and body it receives.
type FakeResponse = (u16, Vec<(String, String)>, Vec<u8>);
type CapturedRequests = Arc<Mutex<Vec<(String, String, Vec<u8>)>>>;

fn fake_runtime(
    responses: Vec<FakeResponse>,
) -> (String, CapturedRequests, std::thread::JoinHandle<()>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("fake runtime binds");
    let endpoint = format!("127.0.0.1:{}", listener.local_addr().expect("local addr").port());
    let captured: CapturedRequests = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&captured);
    let handle = std::thread::spawn(move || {
        for (status, headers, body) in responses {
            let (mut stream, _) = listener.accept().expect("fake runtime accepts");
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(10)))
                .expect("read timeout");
            let mut raw = Vec::new();
            let mut buf = [0_u8; 4096];
            let mut head_end = None;
            let mut content_length = 0_usize;
            while head_end.is_none() {
                let read = stream.read(&mut buf).expect("fake runtime reads");
                assert!(read > 0, "fake runtime request closed early");
                raw.extend_from_slice(&buf[..read]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    head_end = Some(pos);
                    let head = String::from_utf8_lossy(&raw[..pos]).into_owned();
                    for line in head.lines() {
                        if let Some((name, value)) = line.split_once(':') {
                            if name.trim().eq_ignore_ascii_case("content-length") {
                                content_length =
                                    value.trim().parse().expect("content length parses");
                            }
                        }
                    }
                }
            }
            let head_end = head_end.expect("request head terminator");
            while raw.len() < head_end + 4 + content_length {
                let read = stream.read(&mut buf).expect("fake runtime reads body");
                assert!(read > 0, "fake runtime body closed early");
                raw.extend_from_slice(&buf[..read]);
            }
            let request_head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
            let request_line =
                request_head.lines().next().expect("request line").to_owned();
            let request_body = raw[head_end + 4..].to_vec();
            sink.lock().expect("captured lock").push((request_line, request_head, request_body));

            let mut response = format!("HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n", body.len());
            for (name, value) in &headers {
                let _ = write!(response, "{name}: {value}\r\n");
            }
            response.push_str("\r\n");
            stream.write_all(response.as_bytes()).expect("fake runtime writes head");
            stream.write_all(&body).expect("fake runtime writes body");
        }
    });
    (endpoint, captured, handle)
}

fn run<F>(f: F)
where
    F: std::future::Future<Output = ()>,
{
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("current-thread runtime")
        .block_on(f);
}

#[test]
fn runtime_loop_maps_event_dispatches_and_posts_response() {
    let event = br#"{"requestContext":{"http":{"method":"GET","path":"/srv/widget"}},"headers":{"x-mode":"strict"},"body":"hello-runtime","isBase64Encoded":false}"#;
    let (endpoint, captured, server) = fake_runtime(vec![
        (
            200,
            vec![
                (String::from("x-runtime-request-id"), String::from("req-1")),
                (String::from("x-runtime-invocation-id"), String::from("inv-1")),
                (String::from("Content-Type"), String::from("application/json")),
            ],
            event.to_vec(),
        ),
        (202, Vec::new(), Vec::new()),
    ]);

    run(async {
        app().run_runtime_loop(&endpoint, 1).await.expect("runtime loop completes one invocation");
    });
    server.join().expect("fake runtime thread");

    let seen = captured.lock().expect("captured lock").clone();
    assert_eq!(seen.len(), 2, "one next poll and one response post: {seen:?}");
    assert!(seen[0].0.starts_with("GET /runtime/invocation/next"), "polls next: {}", seen[0].0);
    assert!(
        seen[1].0.starts_with("POST /runtime/invocation/req-1/response"),
        "posts to the invocation response: {}",
        seen[1].0
    );
    assert!(
        seen[1].1.contains("x-runtime-invocation-id: inv-1"),
        "echoes the invocation id header: {}",
        seen[1].1
    );
    let posted = String::from_utf8_lossy(&seen[1].2).into_owned();
    assert!(posted.contains("\"statusCode\":200"), "response carries the handler status: {posted}");
    assert!(posted.contains("\"body\":\"hello-runtime\""), "response carries the dispatched body: {posted}");
}

#[test]
fn runtime_loop_reports_invalid_events_through_the_error_endpoint() {
    let (endpoint, captured, server) = fake_runtime(vec![
        (
            200,
            vec![(String::from("x-runtime-request-id"), String::from("req-bad"))],
            b"not json".to_vec(),
        ),
        (202, Vec::new(), Vec::new()),
    ]);

    run(async {
        app().run_runtime_loop(&endpoint, 1).await.expect("loop survives a bad event");
    });
    server.join().expect("fake runtime thread");

    let seen = captured.lock().expect("captured lock").clone();
    assert_eq!(seen.len(), 2, "one poll and one error post: {seen:?}");
    assert!(
        seen[1].0.starts_with("POST /runtime/invocation/req-bad/error"),
        "posts to the invocation error endpoint: {}",
        seen[1].0
    );
    let posted = String::from_utf8_lossy(&seen[1].2).into_owned();
    assert!(
        posted.contains("SERVERLESS_EVENT_INVALID") || posted.contains("not valid json"),
        "error payload explains the failure: {posted}"
    );
}

#[test]
fn modelled_request_shape_is_unchanged_for_direct_callers() {
    let _request = ServerlessRequest::new("GET", "/srv/widget");
}

#[test]
fn runtime_loop_fails_when_the_response_post_is_rejected() {
    let event = br#"{"requestContext":{"http":{"method":"GET","path":"/srv/widget"}},"headers":{},"body":"","isBase64Encoded":false}"#;
    let (endpoint, _captured, server) = fake_runtime(vec![
        (
            200,
            vec![(String::from("x-runtime-request-id"), String::from("req-500"))],
            event.to_vec(),
        ),
        (500, Vec::new(), Vec::new()),
    ]);

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("current-thread runtime");
    let result = runtime.block_on(app().run_runtime_loop(&endpoint, 1));
    server.join().expect("fake runtime thread");
    let error = result.expect_err("rejected post must fail the loop");
    assert_eq!(error.code(), "SERVERLESS_RUNTIME_UNAVAILABLE");
}

#[test]
fn runtime_loop_supports_custom_protocol_config() {
    let event = br#"{"requestContext":{"http":{"method":"GET","path":"/srv/widget"}},"headers":{},"body":"custom","isBase64Encoded":false}"#;
    let config = ServerlessRuntimeConfig::new()
        .with_base_path("/edge/v1/invocations/")
        .with_request_id_header("x-edge-req")
        .with_invocation_id_header("x-edge-inv");
    let (endpoint, captured, server) = fake_runtime(vec![
        (
            200,
            vec![
                (String::from("x-edge-req"), String::from("edge-9")),
                (String::from("x-edge-inv"), String::from("trace-9")),
            ],
            event.to_vec(),
        ),
        (202, Vec::new(), Vec::new()),
    ]);

    run(async {
        app()
            .run_runtime_loop_with_config(&endpoint, 1, &config)
            .await
            .expect("custom config loop succeeds");
    });
    server.join().expect("fake runtime thread");

    let seen = captured.lock().expect("captured lock").clone();
    assert_eq!(seen.len(), 2, "custom config executes poll and post: {seen:?}");
    assert!(seen[0].0.starts_with("GET /edge/v1/invocations/next"), "uses custom next path: {}", seen[0].0);
    assert!(
        seen[1].0.starts_with("POST /edge/v1/invocations/edge-9/response"),
        "uses custom response path: {}",
        seen[1].0
    );
    assert!(
        seen[1].1.contains("x-edge-inv: trace-9"),
        "echoes custom invocation header: {}",
        seen[1].1
    );
}

#[derive(Debug)]
struct OperationEcho;

impl OperationInvoker for OperationEcho {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            Ok(OperationOutput {
                status: 200,
                payload: call.operation.into_bytes(),
                metadata: BTreeMap::new(),
            })
        })
    }
}

#[test]
fn runtime_loop_forwards_raw_query_and_query_string_parameters() {
    let raw_event = br#"{"rawPath":"/srv/widget","rawQueryString":"page=2&sort=desc","requestContext":{"http":{"method":"GET","path":"/srv/widget"}},"headers":{},"body":"","isBase64Encoded":false}"#;
    let map_event = br#"{"rawPath":"/srv/widget","queryStringParameters":{"":"ignored","filter":"a&b","limit":"10"},"requestContext":{"http":{"method":"GET","path":"/srv/widget"}},"headers":{},"body":"","isBase64Encoded":false}"#;
    let bad_query_event = br#"{"rawPath":"/srv/widget","rawQueryString":"page=1\r\nbad=2","requestContext":{"http":{"method":"GET","path":"/srv/widget"}},"headers":{},"body":"","isBase64Encoded":false}"#;
    let (endpoint, captured, server) = fake_runtime(vec![
        (200, vec![(String::from("x-runtime-request-id"), String::from("q-1"))], raw_event.to_vec()),
        (202, Vec::new(), Vec::new()),
        (200, vec![(String::from("x-runtime-request-id"), String::from("q-2"))], map_event.to_vec()),
        (202, Vec::new(), Vec::new()),
        (200, vec![(String::from("x-runtime-request-id"), String::from("q-bad"))], bad_query_event.to_vec()),
        (202, Vec::new(), Vec::new()),
    ]);
    let mut mux = ProtocolMux::new();
    mux.register_http(Box::new(SrvMeta));
    let app = ServerlessApp::new(mux, Arc::new(OperationEcho), Arc::new(orion_facade::Pipeline::new));
    run(async {
        app.run_runtime_loop(&endpoint, 3).await.expect("query loop succeeds");
    });
    server.join().expect("fake runtime thread");
    let seen = captured.lock().expect("captured lock").clone();
    assert_eq!(seen.len(), 6, "three polls and three reports");
    let first = String::from_utf8_lossy(&seen[1].2);
    let second = String::from_utf8_lossy(&seen[3].2);
    let err_path = &seen[5].0;
    assert!(first.contains("GET /srv/widget?page=2&sort=desc"), "rawQueryString forwarded: {first}");
    assert!(second.contains("GET /srv/widget?filter=a%26b&limit=10"), "queryStringParameters forwarded without empty key: {second}");
    assert!(!second.contains("=ignored"), "empty query key dropped: {second}");
    assert!(err_path.contains("/invocation/q-bad/error"), "control bytes in rawQueryString report error: {err_path}");
}
