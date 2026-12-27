//! HEAD body suppression and keep-alive alignment across public and admin listeners.
#![cfg(all(feature = "resilience", feature = "rest"))]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use orion_contracts::{CancellationToken, DomainError};
use orion_mux::{HttpAdapterResponse, HttpProtocolAdapter, MatchPriority, ProtocolMux}; use orion_server::{AppBuilder, BindAddress, HttpLimits, RestRouterInvoker};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

#[derive(Debug)]
struct BodyAdapter;

impl HttpProtocolAdapter for BodyAdapter {
    fn name(&self) -> &'static str {
        "body"
    }

    fn matches_http(&self, method: &str, path: &str, _upgrade: Option<&str>) -> MatchPriority {
        if matches!(method, "GET" | "HEAD") && path == "/body" {
            MatchPriority::Dedicated
        } else {
            MatchPriority::NoMatch
        }
    }

    fn routes_metadata(&self) -> &'static [(&'static str, &'static str)] {
        &[("GET", "/body"), ("HEAD", "/body")]
    }

    fn handle_http(
        &self,
        _method: &str,
        _path: &str,
        _body: &[u8],
        _headers: &BTreeMap<String, String>,
        _invoker: Option<&dyn orion_contracts::OperationInvoker>,
    ) -> Option<Result<HttpAdapterResponse, DomainError>> {
        Some(Ok(HttpAdapterResponse {
            status: 200,
            body: b"representation-body".to_vec(),
            headers: BTreeMap::new(),
        }))
    }
}

async fn connect(addr: SocketAddr) -> TcpStream {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if let Ok(stream) = TcpStream::connect(addr).await {
            return stream;
        }
        assert!(Instant::now() < deadline, "server did not start listening");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn read_until_head_end(stream: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    loop {
        let mut byte = [0_u8; 1];
        let read = stream.read(&mut byte).await.expect("read head byte");
        assert!(read == 1, "connection closed before head end: {buf:?}");
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            return String::from_utf8(buf).expect("utf8 head");
        }
    }
}

#[tokio::test]
async fn head_suppresses_body_and_keeps_next_request_aligned() {
    let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = probe.local_addr().expect("addr");
    drop(probe);
    let mut mux = ProtocolMux::new();
    mux.register_http(Box::new(BodyAdapter));
    let cancel = CancellationToken::new();
    let app = AppBuilder::new()
        .with_bind(BindAddress::Tcp(addr))
        .with_mux(mux)
        .with_invoker(Arc::new(RestRouterInvoker::new()))
        .with_cancellation(cancel.clone())
        .build()
        .expect("build app");
    let server = tokio::spawn(async move { app.run().await });

    let mut stream = connect(addr).await;
    stream
        .write_all(b"HEAD /body HTTP/1.1\r\nhost: localhost\r\n\r\n")
        .await
        .expect("write head request");
    let head_wire = read_until_head_end(&mut stream).await;
    assert!(head_wire.starts_with("HTTP/1.1 200 OK"), "head status: {head_wire}");
    assert!(head_wire.contains("content-length: 19\r\n"), "head length kept: {head_wire}");
    assert!(!head_wire.contains("representation-body"), "no head body: {head_wire}");

    stream
        .write_all(b"GET /body HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n")
        .await
        .expect("write get request");
    let mut rest = Vec::new();
    stream.read_to_end(&mut rest).await.expect("read get response");
    let get_wire = String::from_utf8(rest).expect("utf8 get");
    assert!(get_wire.starts_with("HTTP/1.1 200 OK"), "second response aligned: {get_wire}");
    assert!(get_wire.ends_with("representation-body"), "GET carries body: {get_wire}");
    cancel.cancel();
    let _ = server.await.expect("server join");
}

#[tokio::test]
async fn admin_listener_head_suppresses_body() {
    let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind admin probe");
    let addr = probe.local_addr().expect("addr");
    drop(probe);
    let admin_probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind admin");
    let admin_addr = admin_probe.local_addr().expect("admin addr");
    drop(admin_probe);
    let cancel = CancellationToken::new();
    let app = AppBuilder::new()
        .with_bind(BindAddress::Tcp(addr))
        .with_admin_bind(admin_addr)
        .with_invoker(Arc::new(RestRouterInvoker::new()))
        .with_cancellation(cancel.clone())
        .build()
        .expect("build admin app");
    let server = tokio::spawn(async move { app.run().await });
    let mut stream = connect(admin_addr).await;
    stream
        .write_all(b"HEAD /metrics HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n")
        .await
        .expect("write admin head");
    let mut rest = Vec::new();
    stream.read_to_end(&mut rest).await.expect("read admin head");
    let wire = String::from_utf8(rest).expect("utf8 admin");
    assert!(wire.starts_with("HTTP/1.1 "), "admin status line: {wire}");
    assert!(wire.to_ascii_lowercase().contains("content-length:"), "admin head keeps length: {wire}");
    assert!(wire.ends_with("\r\n\r\n"), "admin HEAD suppresses body: {wire}");
    let mut malformed = connect(admin_addr).await;
    malformed
        .write_all(b"HEAD /metrics HTTP/1.1\r\nhost: invalid/host\r\n\r\n")
        .await
        .expect("write malformed admin head");
    let mut rest = Vec::new();
    malformed.read_to_end(&mut rest).await.expect("read rejected admin head");
    let wire = String::from_utf8(rest).expect("utf8 rejected admin");
    assert!(wire.starts_with("HTTP/1.1 400"), "invalid host rejected: {wire}");
    let mut sanitized = connect(admin_addr).await;
    sanitized
        .write_all(b"HEAD /metrics HTTP/1.1\r\nhost: localhost\r\nx-note: a\xe2\x80\xaeb\r\n\r\n")
        .await
        .expect("write hostile admin head");
    let mut rest = Vec::new();
    sanitized.read_to_end(&mut rest).await.expect("read sanitized admin head");
    let wire = String::from_utf8(rest).expect("utf8 sanitized admin");
    assert!(wire.starts_with("HTTP/1.1 422"), "hostile header rejected: {wire}");
    assert!(wire.ends_with("\r\n\r\n"), "pre-dispatch rejected HEAD has no body: {wire}");
    cancel.cancel();
    let _ = server.await.expect("admin server join");
}

async fn read_one_response(stream: &mut TcpStream) -> String {
    let head = read_until_head_end(stream).await;
    let len: usize = head
        .lines()
        .find_map(|line| line.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().expect("length")))
        .unwrap_or(0);
    let mut body = vec![0_u8; len];
    stream.read_exact(&mut body).await.expect("read body");
    format!("{head}{}", String::from_utf8_lossy(&body))
}

#[tokio::test]
async fn keepalive_cap_closes_connection_after_configured_requests() {
    let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = probe.local_addr().expect("addr");
    drop(probe);
    let mut mux = ProtocolMux::new();
    mux.register_http(Box::new(BodyAdapter));
    let cancel = CancellationToken::new();
    let app = AppBuilder::new()
        .with_bind(BindAddress::Tcp(addr))
        .with_mux(mux)
        .with_http_limits(HttpLimits::default().with_max_keepalive_requests(2))
        .with_invoker(Arc::new(RestRouterInvoker::new()))
        .with_cancellation(cancel.clone())
        .build()
        .expect("build app");
    let server = tokio::spawn(async move { app.run().await });
    let mut stream = connect(addr).await;

    for index in 0..2 {
        stream
            .write_all(b"GET /body HTTP/1.1\r\nhost: localhost\r\n\r\n")
            .await
            .expect("write request");
        let wire = read_one_response(&mut stream).await;
        assert!(wire.starts_with("HTTP/1.1 200 OK"), "request {index} served: {wire}");
        assert!(wire.ends_with("representation-body"), "request {index} body: {wire}");
    }
    // Cap reached: the socket closes after the second response.
    let mut extra = [0_u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut extra)).await;
    match read {
        Ok(Ok(0)) => {}
        Ok(Ok(n)) => panic!("connection should be closed, read {n} more bytes"),
        _ => panic!("connection should close promptly after the cap"),
    }
    cancel.cancel();
    let _ = server.await.expect("server join");
}
