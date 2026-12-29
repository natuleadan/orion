//! Strict HTTP/1 request parsing, framing taxonomy and HEAD suppression tests.

use std::collections::BTreeMap;
use std::future::Future;

use orion_contracts::{DomainError, ErrorKind};
use tokio::io::AsyncWriteExt;

use super::{
    ConnectionDisposition, HeaderTimer, ReadOptions, ReadRequestOutcome, RequestSlot,
    ResponseBodyMode, ResponseWriteOptions, format_response_head,
    read_request_buffered_with_limits, write_response_with_version,
};
use crate::http_version::TransportSecurity;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncReadExt as _;

use crate::http_targets::ConnectionTargets;
use crate::pipeline::Pipeline;
use crate::http_io::ResponseVersion;
use crate::http_server::HttpRequest;
use crate::route_policies::RoutePolicies;
use crate::pipeline::HttpKeepAliveBuffer;
use crate::server_config::{HttpLimits, ServerTimeouts};

fn run<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("test runtime")
        .block_on(future)
}

async fn read_raw(raw: &[u8], options: ReadOptions) -> Result<ReadRequestOutcome, DomainError> {
    let (mut client, mut server) = tokio::io::duplex(16_384);
    client.write_all(raw).await.expect("write raw request");
    drop(client);
    let mut buffer = HttpKeepAliveBuffer::new();
    let mut timer = HeaderTimer::new();
    read_request_buffered_with_limits(&mut server, &mut buffer, |_| 4_096, options, Some(&mut timer)).await
}

fn default_options() -> ReadOptions {
    ReadOptions::new(ServerTimeouts::default(), RequestSlot::Initial)
}

fn assert_rejected(raw: &[u8], label: &str) {
    run(async move {
        let err = read_raw(raw, default_options()).await.expect_err(label);
        assert_eq!(err.kind(), ErrorKind::BadRequest, "{label}: {err:?}");
    });
}

#[test]
fn strict_request_line_and_header_syntax_are_enforced() {
    run(async {
        let valid = b"GET http://example.test/a?b=1 HTTP/1.1\r\nhost: example.test\r\n\r\n";
        let outcome = read_raw(valid, default_options()).await.expect("absolute-form accepted");
        match outcome {
            ReadRequestOutcome::Request(request) => {
                assert_eq!(request.path, "/a?b=1", "absolute-form normalized to origin path");
            }
            ReadRequestOutcome::Eof => panic!("expected request"),
        }
        let options = b"OPTIONS * HTTP/1.1\r\nhost: example.test\r\n\r\n";
        let outcome = read_raw(options, default_options()).await.expect("asterisk OPTIONS accepted");
        match outcome {
            ReadRequestOutcome::Request(request) => assert_eq!(request.path, "*", "asterisk target preserved"),
            ReadRequestOutcome::Eof => panic!("expected request"),
        }
        let leading = b"\r\nGET / HTTP/1.1\r\nhost: example.test\r\n\r\n";
        let outcome = read_raw(leading, default_options()).await.expect("leading CRLF ignored");
        match outcome {
            ReadRequestOutcome::Request(request) => assert_eq!(request.path, "/", "leading CRLF request path"),
            ReadRequestOutcome::Eof => panic!("expected request"),
        }
    });
    for (raw, label) in [
        (&b"GET  / HTTP/1.1\r\nhost: a\r\n\r\n"[..], "double space"),
        (&b"GET / HTTP/1.1 extra\r\nhost: a\r\n\r\n"[..], "extra token"),
        (&b"GET /\r\nhost: a\r\n\r\n"[..], "missing version"),
        (&b"GE(T) / HTTP/1.1\r\nhost: a\r\n\r\n"[..], "method not token"),
        (&b"GET /a#b HTTP/1.1\r\nhost: a\r\n\r\n"[..], "fragment target"),
        (&b"GET * HTTP/1.1\r\nhost: a\r\n\r\n"[..], "asterisk non-options"),
        (&b"GET http://user@host/a HTTP/1.1\r\nhost: a\r\n\r\n"[..], "userinfo authority"),
        (&b"GET http:///a HTTP/1.1\r\nhost: a\r\n\r\n"[..], "empty authority"),
        (&b"GET http://a\\b/x HTTP/1.1\r\nhost: a\r\n\r\n"[..], "authority backslash"),
        (&b"GET / HTTP/1.1\r\nHost : a\r\n\r\n"[..], "space before colon"),
        (&b"GET / HTTP/1.1\r\nx@y: 1\r\nhost: a\r\n\r\n"[..], "invalid name char"),
        (&b"GET / HTTP/1.1\r\nhost: a\r\nx: a\x00b\r\n\r\n"[..], "nul in value"),
        (&b"GET / HTTP/1.1\r\nhost: a\r\nx: a\x7fb\r\n\r\n"[..], "del in value"),
    ] {
        assert_rejected(raw, label);
    }
}

#[test]
fn host_length_and_header_duplicates_are_strict() {
    for (raw, label) in [
        (&b"GET / HTTP/1.1\r\nx: 1\r\n\r\n"[..], "missing host"),
        (&b"GET / HTTP/1.1\r\nhost: a\r\nhost: b\r\n\r\n"[..], "duplicate host"),
        (&b"GET / HTTP/1.1\r\nhost:\r\n\r\n"[..], "empty host"),
        (&b"GET / HTTP/1.1\r\nhost: a@b\r\n\r\n"[..], "host userinfo"),
        (&b"GET / HTTP/1.1\r\nhost: a/b\r\n\r\n"[..], "host slash"),
        (&b"GET / HTTP/1.1\r\nhost: a?b\r\n\r\n"[..], "host query"),
        (&b"GET / HTTP/1.1\r\nhost: a#b\r\n\r\n"[..], "host fragment"),
        (&b"GET / HTTP/1.1\r\nhost: a b\r\n\r\n"[..], "host space"),
        (&b"GET / HTTP/1.1\r\nhost: a\\b\r\n\r\n"[..], "host backslash"),
        (
            &b"POST / HTTP/1.1\r\nhost: a\r\ncontent-length: 1\r\ncontent-length: 1\r\n\r\nx"[..],
            "duplicate content-length",
        ),
        (&b"POST / HTTP/1.1\r\nhost: a\r\ncontent-length: +5\r\n\r\nhello"[..], "signed content-length"),
        (&b"POST / HTTP/1.1\r\nhost: a\r\ncontent-length: 5x\r\n\r\n"[..], "junk content-length"),
        (
            &b"POST / HTTP/1.1\r\nhost: a\r\ncontent-type: application/json\r\ncontent-type: text/plain\r\ncontent-length: 0\r\n\r\n"[..],
            "duplicate content-type",
        ),
        (
            &b"POST / HTTP/1.1\r\nhost: a\r\ntransfer-encoding: chunked\r\ntransfer-encoding: chunked\r\n\r\n0\r\n\r\n"[..],
            "duplicate transfer-encoding",
        ),
        (
            &b"POST / HTTP/1.1\r\nhost: a\r\ncontent-length: 0\r\ntransfer-encoding: chunked\r\n\r\n0\r\n\r\n"[..],
            "conflicting content-length and transfer-encoding",
        ),
    ] {
        assert_rejected(raw, label);
    }
    run(async {
        let options = ReadOptions {
            limits: HttpLimits::new().with_allow_http10(),
            ..default_options()
        };
        for (raw, label) in [
            (&b"POST / HTTP/1.0\r\nhost: a\r\ntransfer-encoding: chunked\r\n\r\n0\r\n\r\n"[..], "te on 1.0"),
            (&b"POST / HTTP/1.0\r\nhost: a\r\n\r\n"[..], "post 1.0 without length"),
        ] {
            let err = read_raw(raw, options.clone()).await.expect_err(label);
            assert_eq!(err.kind(), ErrorKind::BadRequest, "{label}: {err:?}");
        }
    });
}

#[test]
fn truncated_fixed_body_is_rejected_instead_of_truncated() {
    run(async {
        let raw = b"POST / HTTP/1.1\r\nhost: a\r\ncontent-length: 5\r\n\r\nab";
        let err = read_raw(raw, default_options()).await.expect_err("truncated body rejected");
        assert_eq!(err.kind(), ErrorKind::BadRequest, "truncated fixed body: {err:?}");
        assert_eq!(err.code(), "HTTP_BAD_REQUEST", "stable bad request code");
    });
}

#[test]
fn chunked_extensions_reject_invalid_quoted_data() {
    run(async {
        let raw = b"POST / HTTP/1.1\r\nhost: a\r\ntransfer-encoding: chunked\r\n\r\n1;x=\"unterminated\r\na\r\n0\r\n\r\n";
        let err = read_raw(raw, default_options()).await.expect_err("bad extension rejected");
        assert_eq!(err.kind(), ErrorKind::BadRequest, "invalid extension: {err:?}");
    });
}

#[test]
fn transport_error_taxonomy_maps_400_and_431() {
    assert_eq!(ErrorKind::BadRequest.http_status(), 400, "bad request is 400");
    assert_eq!(ErrorKind::HeadersTooLarge.http_status(), 431, "header overflow is 431");
    assert_eq!(ErrorKind::InvalidInput.http_status(), 422, "validation remains 422");
    let err = orion_mux::http_util::headers_too_large("too many headers");
    assert_eq!(err.kind(), ErrorKind::HeadersTooLarge, "helper uses HeadersTooLarge");
    assert_eq!(err.code(), "HTTP_HEADERS_TOO_LARGE", "stable code");
    run(async {
        let limits = HttpLimits::new().with_max_header_bytes(16);
        let options = ReadOptions { limits, ..default_options() };
        let err = read_raw(b"GET / HTTP/1.1\r\nhost: a\r\n\r\n", options)
            .await
            .expect_err("head over limit");
        assert_eq!(err.kind(), ErrorKind::HeadersTooLarge, "head overflow kind");
    });
}

#[test]
fn head_responses_suppress_body_and_preserve_content_length() {
    run(async {
        let extra = BTreeMap::from([(String::from("content-type"), String::from("text/plain"))]);
        let options = ResponseWriteOptions::http11(
            TransportSecurity::Plain,
            ServerTimeouts::default(),
            ConnectionDisposition::Close,
        )
        .with_body_mode(ResponseBodyMode::HeadOnly);
        let (mut client, mut server) = tokio::io::duplex(1_024);
        write_response_with_version(&mut server, 200, b"hello", &extra, options)
            .await
            .expect("head write");
        drop(server);
        let mut wire = Vec::new();
        client.read_to_end(&mut wire).await.expect("read head response");
        let text = String::from_utf8(wire).expect("utf8 head");
        assert!(text.starts_with("HTTP/1.1 200 OK"), "status line: {text}");
        assert!(text.contains("content-length: 5\r\n"), "representation length kept: {text}");
        assert!(text.ends_with("\r\n\r\n"), "no body bytes after head: {text}");
        assert!(!text.contains("hello"), "body suppressed: {text}");

        let extra_wrong = BTreeMap::from([
            (String::from("content-type"), String::from("text/plain")),
            (String::from("content-length"), String::from("99")),
        ]);
        let (mut client, mut server) = tokio::io::duplex(1_024);
        let options = ResponseWriteOptions::http11(
            TransportSecurity::Plain,
            ServerTimeouts::default(),
            ConnectionDisposition::Close,
        )
        .with_body_mode(ResponseBodyMode::HeadOnly);
        write_response_with_version(&mut server, 200, b"hello", &extra_wrong, options)
            .await
            .expect("head write with stale length");
        drop(server);
        let mut wire = Vec::new();
        client.read_to_end(&mut wire).await.expect("read head response");
        let text = String::from_utf8(wire).expect("utf8 head");
        assert!(text.contains("content-length: 5\r\n"), "HEAD length follows representation: {text}");

        let error_options = ResponseWriteOptions::http11(
            TransportSecurity::Plain,
            ServerTimeouts::default(),
            ConnectionDisposition::Close,
        )
        .with_body_mode(ResponseBodyMode::HeadOnly);
        let (mut client, mut server) = tokio::io::duplex(1_024);
        write_response_with_version(&mut server, 400, b"problem", &extra, error_options)
            .await
            .expect("head error write");
        drop(server);
        let mut wire = Vec::new();
        client.read_to_end(&mut wire).await.expect("read error head");
        let text = String::from_utf8(wire).expect("utf8 error head");
        assert!(text.starts_with("HTTP/1.1 400 Bad Request"), "error status: {text}");
        assert!(text.contains("content-length: 7\r\n"), "error length kept: {text}");
        assert!(text.ends_with("\r\n\r\n"), "error body suppressed: {text}");
    });
}

#[test]
fn not_modified_keeps_explicit_content_length() {
    let extra = BTreeMap::from([(String::from("content-length"), String::from("13"))]);
    let head = format_response_head(
        304,
        Some(0),
        &extra,
        TransportSecurity::Plain,
        ConnectionDisposition::KeepAlive,
    );
    assert!(head.contains("content-length: 13\r\n"), "explicit 304 length kept: {head}");
    assert!(!head.contains("transfer-encoding"), "no chunked framing: {head}");
    let invalid = BTreeMap::from([(String::from("content-length"), String::from("+13"))]);
    let head = format_response_head(
        304,
        Some(0),
        &invalid,
        TransportSecurity::Plain,
        ConnectionDisposition::KeepAlive,
    );
    assert!(!head.contains("content-length"), "signed 304 length dropped: {head}");
}

struct OkInvoker;

impl orion_contracts::OperationInvoker for OkInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a orion_contracts::CallContext,
        _call: orion_contracts::OperationCall,
    ) -> orion_contracts::BoxFuture<'a, Result<orion_contracts::OperationOutput, DomainError>> {
        Box::pin(async { Ok(orion_contracts::OperationOutput { status: 200, payload: b"ok".to_vec(), metadata: BTreeMap::new() }) })
    }
}

#[tokio::test]
async fn http10_response_uses_10_line_and_closes_even_with_a_second_request_queued() {
        let policies = RoutePolicies { http_limits: crate::server_config::HttpLimits::new().with_allow_http10(), ..RoutePolicies::default() };
        let targets = ConnectionTargets { mux: Arc::new(orion_mux::mux::ProtocolMux::new()), invoker: Arc::new(OkInvoker), factory: Arc::new(Pipeline::new), admission: None, policies: std::sync::Arc::new(policies), cancellation: orion_contracts::CancellationToken::new(), hooks: None, transport_security: crate::http_version::TransportSecurity::Plain, peer_credentials: None };
        let (mut client, server) = tokio::io::duplex(8_192);
        let payload = b"GET /one HTTP/1.0\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\nGET /two HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        client.write_all(payload).await.expect("write");
        let peer: std::net::SocketAddr = "127.0.0.1:4321".parse().expect("peer");
        let server_task = tokio::spawn(async move {
            Box::pin(crate::http_conn::handle_connection_loop(server, peer, targets, crate::HttpTransportVersion::Http1, None)).await;
        });
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut out)).await;
        server_task.await.expect("server task");
        let text = String::from_utf8_lossy(&out).into_owned();
        assert!(text.starts_with("HTTP/1.0 200"), "1.0 request answered with 1.0 line: {text}");
        assert!(text.contains("connection: close"), "1.0 response closes: {text}");
        assert_eq!(text.matches("200 OK").count(), 1, "only the first request is answered: {text}");
}

#[tokio::test]
async fn finish_connection_forces_close_for_http10_even_when_keepalive_requested() {
        let targets = ConnectionTargets { mux: Arc::new(orion_mux::mux::ProtocolMux::new()), invoker: Arc::new(OkInvoker), factory: Arc::new(Pipeline::new), admission: None, policies: std::sync::Arc::new(RoutePolicies::default()), cancellation: orion_contracts::CancellationToken::new(), hooks: None, transport_security: crate::http_version::TransportSecurity::Plain, peer_credentials: None };
        let (mut client, mut server) = tokio::io::duplex(4_096);
        let request = HttpRequest { method: String::from("GET"), path: String::from("/"), headers: BTreeMap::new(), body: Vec::new(), is_http2: false };
        let peer: std::net::SocketAddr = "127.0.0.1:4321".parse().expect("peer");
        let disposition = Box::pin(crate::http_dispatch::finish_connection(&mut server, targets, crate::request_hooks::request_id_from(&request), request, peer, ConnectionDisposition::KeepAlive, ResponseVersion::Http10, None, &mut String::new())).await;
        assert_eq!(disposition, ConnectionDisposition::Close, "HTTP/1.0 forces close despite keep-alive request");
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(1), client.read_to_end(&mut out)).await;
        let text = String::from_utf8_lossy(&out).into_owned();
        assert!(text.starts_with("HTTP/1.0 200") && text.contains("connection: close"), "1.0 close emitted: {text}");
}

#[tokio::test]
async fn finish_connection_honors_the_caller_request_id() {
        let targets = ConnectionTargets { mux: Arc::new(orion_mux::mux::ProtocolMux::new()), invoker: Arc::new(OkInvoker), factory: Arc::new(Pipeline::new), admission: None, policies: std::sync::Arc::new(RoutePolicies::default()), cancellation: orion_contracts::CancellationToken::new(), hooks: None, transport_security: TransportSecurity::Plain, peer_credentials: None };
        let (mut client, mut server) = tokio::io::duplex(4_096);
        let request = HttpRequest { method: String::from("GET"), path: String::from("/"), headers: BTreeMap::new(), body: Vec::new(), is_http2: false };
        let peer: std::net::SocketAddr = "127.0.0.1:4321".parse().expect("peer");
        let _disposition = Box::pin(crate::http_dispatch::finish_connection(&mut server, targets, String::from("req-custom-platinum"), request, peer, ConnectionDisposition::Close, ResponseVersion::Http11, None, &mut String::new())).await;
        drop(server);
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(1), client.read_to_end(&mut out)).await;
        let text = String::from_utf8_lossy(&out).into_owned();
        assert!(text.contains("x-request-id: req-custom-platinum"), "caller request id reaches the response head: {text}");
}

#[tokio::test]
async fn real_socket_open_and_close_advance_connection_counters() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind ephemeral");
        let addr = listener.local_addr().expect("local addr");
        let targets = ConnectionTargets { mux: Arc::new(orion_mux::mux::ProtocolMux::new()), invoker: Arc::new(OkInvoker), factory: Arc::new(Pipeline::new), admission: None, policies: std::sync::Arc::new(RoutePolicies::default()), cancellation: orion_contracts::CancellationToken::new(), hooks: None, transport_security: TransportSecurity::Plain, peer_credentials: None };
        let server_task = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.expect("accept client");
            crate::http_dispatch::handle_connection(stream, peer, targets, crate::HttpTransportVersion::Http1).await;
        });
        let opened_before = crate::http_metrics::connections_opened();
        let closed_before = crate::http_metrics::connections_closed();
        let mut client = tokio::net::TcpStream::connect(addr).await.expect("connect client");
        client.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.expect("write request");
        let mut out = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut out)).await;
        let text = String::from_utf8_lossy(&out).into_owned();
        assert!(text.starts_with("HTTP/1.1 200"), "socket request served: {text}");
        assert!(read.is_ok(), "socket closes after the response");
        server_task.await.expect("server task joins");
        assert!(crate::http_metrics::connections_opened() > opened_before, "opened counter advanced over a real socket");
        assert!(crate::http_metrics::connections_closed() > closed_before, "closed counter advanced over a real socket");
}

/// Writer whose bytes are accepted after a delay but whose flush never
/// completes: the small-response budget must cover write and flush together.
struct DelayedWriteStuckFlush {
    delay: std::pin::Pin<Box<tokio::time::Sleep>>,
}

impl tokio::io::AsyncWrite for DelayedWriteStuckFlush {
    fn poll_write(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
        match self.delay.as_mut().poll(cx) {
            std::task::Poll::Ready(()) => std::task::Poll::Ready(Ok(buf.len())),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
    fn poll_flush(self: std::pin::Pin<&mut Self>, _cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Pending
    }
    fn poll_shutdown(self: std::pin::Pin<&mut Self>, _cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Pending
    }
}

#[tokio::test]
async fn small_response_budget_covers_write_and_terminal_step_together() {
    for disposition in [ConnectionDisposition::KeepAlive, ConnectionDisposition::Close] {
        let timeouts = ServerTimeouts { write_chunk_ms: 300, ..ServerTimeouts::default() };
        let options = ResponseWriteOptions::http11(TransportSecurity::Plain, timeouts, disposition);
        let mut writer = DelayedWriteStuckFlush { delay: Box::pin(tokio::time::sleep(Duration::from_millis(150))) };
        let started = std::time::Instant::now();
        let result = write_response_with_version(&mut writer, 200, b"hello", &BTreeMap::new(), options).await;
        let elapsed = started.elapsed();
        let error = result.expect_err("stuck terminal step must fail");
        let want = match disposition {
            ConnectionDisposition::KeepAlive => "flush timeout",
            ConnectionDisposition::Close => "shutdown timeout",
        };
        assert_eq!(error.message(), want, "phase message preserved for {disposition:?}");
        assert!(elapsed >= Duration::from_millis(250), "budget honored before failing: {elapsed:?}");
        assert!(elapsed < Duration::from_millis(420), "one budget covers write plus terminal step: {elapsed:?}");
    }
}

struct EchoPayloadInvoker;

impl orion_contracts::OperationInvoker for EchoPayloadInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a orion_contracts::CallContext,
        call: orion_contracts::OperationCall,
    ) -> orion_contracts::BoxFuture<'a, Result<orion_contracts::OperationOutput, DomainError>> {
        Box::pin(async move { Ok(orion_contracts::OperationOutput { status: 200, payload: call.payload, metadata: BTreeMap::new() }) })
    }
}

#[tokio::test]
async fn per_route_body_caps_stay_per_route_on_one_connection() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind ephemeral");
    let addr = listener.local_addr().expect("local addr");
    let table = crate::route_policies::RouteTable::new()
        .group("tight", crate::route_policies::RoutePolicy::new().with_max_bytes(4))
        .group("roomy", crate::route_policies::RoutePolicy::new().with_max_bytes(1_000))
        .route("/tight", "tight")
        .route("/roomy", "roomy");
    let factory = Arc::new(move || Pipeline::new().with_route_table(table.clone()));
    let targets = ConnectionTargets { mux: Arc::new(orion_mux::mux::ProtocolMux::new()), invoker: Arc::new(EchoPayloadInvoker), factory, admission: None, policies: std::sync::Arc::new(RoutePolicies::default()), cancellation: orion_contracts::CancellationToken::new(), hooks: None, transport_security: TransportSecurity::Plain, peer_credentials: None };
    let server_task = tokio::spawn(async move {
        let (stream, peer) = listener.accept().await.expect("accept client");
        crate::http_dispatch::handle_connection(stream, peer, targets, crate::HttpTransportVersion::Http1).await;
    });
    let mut client = tokio::net::TcpStream::connect(addr).await.expect("connect client");
    client.write_all(b"POST /tight HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\n1234").await.expect("write first");
    let mut raw = Vec::new();
    let mut byte = [0_u8; 1];
    while !raw.ends_with(b"\r\n\r\n") {
        client.read_exact(&mut byte).await.expect("read head");
        raw.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&raw).into_owned();
    assert!(head.starts_with("HTTP/1.1 200"), "tight cap admits its 4 bytes: {head}");
    let len: usize = head
        .lines()
        .find_map(|line| line.to_ascii_lowercase().strip_prefix("content-length:").map(|value| value.trim().parse().expect("length")))
        .expect("content-length");
    let mut body = vec![0_u8; len];
    client.read_exact(&mut body).await.expect("read body");
    assert_eq!(body, b"1234", "first payload reaches the invoker byte for byte");
    let mut second = Vec::from(&b"POST /roomy HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: 500\r\n\r\n"[..]);
    second.extend_from_slice(&vec![b'x'; 500]);
    client.write_all(&second).await.expect("write second");
    let mut out = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut out)).await;
    let text = String::from_utf8_lossy(&out).into_owned();
    assert!(read.is_ok(), "socket closes after second response");
    assert!(text.starts_with("HTTP/1.1 200"), "roomy cap admits 500 bytes on the same connection: {text}");
    assert!(text.contains(&"x".repeat(500)), "second payload reaches the invoker byte for byte");
    server_task.await.expect("server task joins");
}

#[tokio::test]
async fn toggling_factory_cap_is_reresolved_per_request_on_one_connection() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind ephemeral");
    let addr = listener.local_addr().expect("local addr");
    let calls = Arc::new(AtomicUsize::new(0));
    let factory = Arc::new(move || {
        if calls.fetch_add(1, Ordering::SeqCst) == 0 {
            Pipeline::new().with_max_body_bytes(4)
        } else {
            Pipeline::new().with_max_body_bytes(1_000)
        }
    });
    let targets = ConnectionTargets { mux: Arc::new(orion_mux::mux::ProtocolMux::new()), invoker: Arc::new(EchoPayloadInvoker), factory, admission: None, policies: std::sync::Arc::new(RoutePolicies::default()), cancellation: orion_contracts::CancellationToken::new(), hooks: None, transport_security: TransportSecurity::Plain, peer_credentials: None };
    let server_task = tokio::spawn(async move {
        let (stream, peer) = listener.accept().await.expect("accept client");
        crate::http_dispatch::handle_connection(stream, peer, targets, crate::HttpTransportVersion::Http1).await;
    });
    let mut client = tokio::net::TcpStream::connect(addr).await.expect("connect client");
    client.write_all(b"POST /toggle HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\n1234").await.expect("write first");
    let mut raw = Vec::new();
    let mut byte = [0_u8; 1];
    while !raw.ends_with(b"\r\n\r\n") {
        client.read_exact(&mut byte).await.expect("read head");
        raw.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&raw).into_owned();
    assert!(head.starts_with("HTTP/1.1 200"), "tight first cap admits 4 bytes: {head}");
    let len: usize = head.lines().find_map(|line| line.to_ascii_lowercase().strip_prefix("content-length:").map(|value| value.trim().parse().expect("length"))).expect("content-length");
    let mut body = vec![0_u8; len];
    client.read_exact(&mut body).await.expect("read body");
    assert_eq!(body, b"1234", "first payload echoed");
    let mut second = Vec::from(&b"POST /toggle HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: 500\r\n\r\n"[..]);
    second.extend_from_slice(&vec![b'x'; 500]);
    client.write_all(&second).await.expect("write second");
    let mut out = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut out)).await;
    let text = String::from_utf8_lossy(&out).into_owned();
    assert!(read.is_ok(), "socket closes after second response");
    assert!(text.starts_with("HTTP/1.1 200"), "toggled roomy cap admits 500 bytes on the same connection: {text}");
    assert!(text.contains(&"x".repeat(500)), "second payload echoed byte for byte");
    server_task.await.expect("server task joins");
}
