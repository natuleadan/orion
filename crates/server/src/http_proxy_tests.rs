//! Unit tests for `http_proxy` forwarding and resolved failover.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::HttpProxyAdapter;
use orion_runtime::dns_guard::ProxyUpstreamPolicy;
use orion_mux::mux::HttpProtocolAdapter;

#[test]
fn proxy_forwards_under_prefix_and_reports_upstream_response() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind upstream");
    let authority = format!("127.0.0.1:{}", listener.local_addr().expect("addr").port());
    let captured: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let captured_writer = Arc::clone(&captured);
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let mut buf = [0_u8; 8192];
        let read = stream.read(&mut buf).expect("read request");
        *captured_writer.lock().expect("capture lock") =
            String::from_utf8_lossy(&buf[..read]).into_owned();
        stream
            .write_all(b"HTTP/1.1 201 Created\r\ncontent-length: 11\r\nx-upstream: yes\r\nconnection: close\r\n\r\nupstream-ok")
            .expect("write response");
    });
    let proxy = HttpProxyAdapter::new(&authority, "/api", 2_000, 1 << 20)
        .expect("proxy")
        .with_upstream_policy(ProxyUpstreamPolicy::SidecarLoopback);
    let headers = BTreeMap::from([(String::from("x-test"), String::from("1"))]);
    let response = proxy
        .handle_http("GET", "/api/orders?x=1", &[], &headers, None)
        .expect("matches prefix")
        .expect("forward succeeds");
    server.join().expect("server thread");
    assert_eq!(response.status, 201);
    assert_eq!(response.body, b"upstream-ok");
    assert_eq!(response.headers.get("x-upstream").map(String::as_str), Some("yes"));
    let request = captured.lock().expect("capture lock").clone();
    assert!(request.starts_with("GET /orders?x=1 HTTP/1.1"), "prefix stripped: {request}");
    assert!(request.to_ascii_lowercase().contains("x-test: 1"), "headers forwarded: {request}");

    assert!(proxy.handle_http("GET", "/other", &[], &headers, None).is_none());
    let _ = Duration::from_millis(1);
}

#[test]
fn proxy_rejects_malformed_upstream() {
    assert!(HttpProxyAdapter::new("http://127.0.0.1:9000", "/api", 100, 1024).is_err());
    assert!(HttpProxyAdapter::new("127.0.0.1", "/api", 100, 1024).is_err());
    assert!(HttpProxyAdapter::new("127.0.0.1:9000", "/api", 100, 1024).is_ok());
}

#[cfg(all(feature = "grpc", feature = "resilience"))]
#[test]
fn resolved_proxy_fails_over_to_the_live_upstream() {
    use orion_transport_grpc::{EndpointResolver, GrpcStatus};

    #[derive(Debug)]
    struct ListResolver(Vec<String>);

    impl EndpointResolver for ListResolver {
        fn resolve(&self, _target: &str) -> Result<Vec<String>, GrpcStatus> {
            Ok(self.0.clone())
        }
    }

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind upstream");
    let authority = format!("127.0.0.1:{}", listener.local_addr().expect("addr").port());
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let mut buf = [0_u8; 8192];
        let _read = stream.read(&mut buf).expect("read request");
        stream
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 9\r\nconnection: close\r\n\r\nlive-body")
            .expect("write response");
    });
    // Port 1 is closed on loopback: the first attempt fails fast and the
    // sequential failover must reach the live authority within the attempt budget.
    let resolver = Arc::new(ListResolver(vec![String::from("127.0.0.1:1"), authority]));
    let proxy = HttpProxyAdapter::with_resolver(resolver, "svc.inventory", "/api", 2_000, 1 << 20)
        .expect("resolved proxy")
        .with_upstream_policy(ProxyUpstreamPolicy::SidecarLoopback);
    let response = proxy
        .handle_http("GET", "/api/ping", &[], &BTreeMap::new(), None)
        .expect("matches prefix")
        .expect("forward succeeds after failover");
    server.join().expect("server thread");
    assert_eq!(response.status, 200);
    assert_eq!(response.body, b"live-body");
}

#[cfg(all(feature = "grpc", feature = "resilience"))]
#[test]
fn resolved_proxy_does_not_retry_non_idempotent_methods() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use orion_transport_grpc::{EndpointResolver, GrpcStatus};

    #[derive(Debug)]
    struct ListResolver(Vec<String>);

    impl EndpointResolver for ListResolver {
        fn resolve(&self, _target: &str) -> Result<Vec<String>, GrpcStatus> {
            Ok(self.0.clone())
        }
    }

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind upstream");
    listener.set_nonblocking(true).expect("nonblocking listener");
    let authority = format!("127.0.0.1:{}", listener.local_addr().expect("addr").port());
    let hits = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let hits_run = Arc::clone(&hits);
    let stop_run = Arc::clone(&stop);
    let server = std::thread::spawn(move || {
        while !stop_run.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    hits_run.fetch_add(1, Ordering::SeqCst);
                    let mut buf = [0_u8; 8192];
                    let _read = stream.read(&mut buf).expect("read proxied request");
                    let _written = stream.write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-length: 9\r\nconnection: close\r\n\r\nlive-body",
                    );
                }
                Err(ref err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let resolver = Arc::new(ListResolver(vec![String::from("127.0.0.1:1"), authority]));
    let proxy = HttpProxyAdapter::with_resolver(resolver, "svc.inventory", "/api", 2_000, 1 << 20)
        .expect("resolved proxy")
        .with_upstream_policy(ProxyUpstreamPolicy::SidecarLoopback);
    let failed = proxy
        .handle_http("POST", "/api/orders", b"payload", &BTreeMap::new(), None)
        .expect("matches prefix")
        .is_err();
    assert!(failed, "non-idempotent POST gets one attempt and fails on the dead authority");
    stop.store(true, Ordering::SeqCst);
    server.join().expect("upstream thread");
    assert_eq!(hits.load(Ordering::SeqCst), 0, "live upstream never received the POST");
}

#[test]
fn public_only_policy_blocks_loopback_upstream_before_connect() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind upstream");
    let authority = format!("127.0.0.1:{}", listener.local_addr().expect("addr").port());
    let proxy = HttpProxyAdapter::new(&authority, "/api", 2_000, 1 << 20).expect("proxy");
    let err = proxy
        .handle_http("GET", "/api/orders", &[], &BTreeMap::new(), None)
        .expect("matches prefix")
        .expect_err("loopback upstream must be blocked under PublicOnly");
    assert_eq!(err.code(), "HTTP_PROXY_UPSTREAM_BLOCKED");
}

#[test]
fn traversal_remainders_are_rejected_without_upstream_hits() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind upstream");
    listener.set_nonblocking(true).expect("nonblocking listener");
    let authority = format!("127.0.0.1:{}", listener.local_addr().expect("addr").port());
    let hits = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let hits_run = Arc::clone(&hits);
    let stop_run = Arc::clone(&stop);
    let server = std::thread::spawn(move || {
        while !stop_run.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    hits_run.fetch_add(1, Ordering::SeqCst);
                    let mut buf = [0_u8; 4096];
                    let _read = stream.read(&mut buf);
                    let _written = stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok");
                }
                Err(ref err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    let proxy = HttpProxyAdapter::new(&authority, "/api", 2_000, 1 << 20)
        .expect("proxy")
        .with_upstream_policy(ProxyUpstreamPolicy::SidecarLoopback);
    for path in ["/api/../admin", "/api//admin", "/api/%2e%2e/admin"] {
        let err = proxy
            .handle_http("GET", path, &[], &BTreeMap::new(), None)
            .expect("matches prefix")
            .expect_err("traversal remainder rejected");
        assert_eq!(err.code(), "HTTP_PROXY_REQUEST_INVALID", "path {path}");
    }
    stop.store(true, Ordering::SeqCst);
    server.join().expect("upstream thread");
    assert_eq!(hits.load(Ordering::SeqCst), 0, "no traversal request reached the upstream");
}

#[test]
fn hop_by_hop_and_connection_listed_headers_are_stripped_both_ways() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind upstream");
    let authority = format!("127.0.0.1:{}", listener.local_addr().expect("addr").port());
    let captured: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let captured_writer = Arc::clone(&captured);
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let mut buf = [0_u8; 8192];
        let read = stream.read(&mut buf).expect("read request");
        *captured_writer.lock().expect("capture lock") =
            String::from_utf8_lossy(&buf[..read]).into_owned();
        stream
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: X-Resp-Evil\r\nx-resp-evil: 1\r\nx-keep: yes\r\n\r\nok")
            .expect("write response");
    });
    let proxy = HttpProxyAdapter::new(&authority, "/api", 2_000, 1 << 20)
        .expect("proxy")
        .with_upstream_policy(ProxyUpstreamPolicy::SidecarLoopback);
    let headers = BTreeMap::from([
        (String::from("connection"), String::from("X-Evil, keep-alive")),
        (String::from("x-evil"), String::from("1")),
        (String::from("te"), String::from("trailers")),
        (String::from("x-forwarded-for"), String::from("9.9.9.9")),
        (String::from("x-real-ip"), String::from("127.0.0.1")),
        (String::from("x-keep"), String::from("yes")),
    ]);
    let response = proxy
        .handle_http("GET", "/api/orders", &[], &headers, None)
        .expect("matches prefix")
        .expect("forward succeeds");
    server.join().expect("server thread");
    let request = captured.lock().expect("capture lock").clone();
    let lowered = request.to_ascii_lowercase();
    assert!(!lowered.contains("x-evil"), "connection-listed header stripped: {request}");
    assert!(!lowered.contains("te: trailers"), "TE stripped: {request}");
    assert!(!lowered.contains("x-forwarded-for"), "inbound forwarding chain dropped: {request}");
    assert_eq!(lowered.matches("x-real-ip:").count(), 1, "exactly one server x-real-ip: {request}");
    assert!(lowered.contains("x-keep: yes"), "ordinary header forwarded: {request}");
    assert_eq!(response.headers.get("x-keep").map(String::as_str), Some("yes"));
    assert!(!response.headers.contains_key("x-resp-evil"), "response listed header stripped: {:?}", response.headers);
}

#[test]
fn https_mode_validates_ca_and_blocks_before_connect() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind upstream");
    let authority = format!("127.0.0.1:{}", listener.local_addr().expect("addr").port());
    assert!(
        HttpProxyAdapter::new_https(&authority, "/api", 500, 1024, Vec::new()).is_err(),
        "empty ca bundle rejected at build"
    );
    let proxy = HttpProxyAdapter::new_https(&authority, "/api", 500, 1 << 20, vec![1, 2, 3])
        .expect("https proxy builds");
    let err = proxy
        .handle_http("GET", "/api/orders", &[], &BTreeMap::new(), None)
        .expect("matches prefix")
        .expect_err("loopback blocked under PublicOnly before any TLS attempt");
    assert_eq!(err.code(), "HTTP_PROXY_UPSTREAM_BLOCKED");

    let sidecar = proxy.with_upstream_policy(ProxyUpstreamPolicy::SidecarLoopback);
    let err = sidecar
        .handle_http("GET", "/api/orders", &[], &BTreeMap::new(), None)
        .expect("matches prefix")
        .expect_err("garbage ca bundle cannot complete a TLS exchange");
    assert_ne!(err.code(), "HTTP_PROXY_UPSTREAM_BLOCKED", "validation passed; TLS itself failed: {err:?}");
}

fn spawn_upstream(body: &'static [u8]) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind upstream");
    let authority = format!("127.0.0.1:{}", listener.local_addr().expect("addr").port());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let mut buf = [0_u8; 8192];
            let _ = stream.read(&mut buf);
            let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", body.len());
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(body);
        }
    });
    authority
}

#[test]
fn balanced_proxy_rotates_across_upstreams() {
    let first = spawn_upstream(b"one");
    let second = spawn_upstream(b"two");
    let proxy = HttpProxyAdapter::new_rotating(&[first, second], "/api", 2_000, 1 << 20)
        .expect("rotating_pool proxy")
        .with_upstream_policy(ProxyUpstreamPolicy::SidecarLoopback);
    let headers = BTreeMap::new();
    let one = proxy.handle_http("GET", "/api/a", &[], &headers, None).expect("matches").expect("forwards");
    let two = proxy.handle_http("GET", "/api/b", &[], &headers, None).expect("matches").expect("forwards");
    assert_eq!(one.body, b"one");
    assert_eq!(two.body, b"two", "round-robin picks the next upstream");
}

#[test]
fn domain_gate_and_modifiers_apply() {
    let authority = spawn_upstream(b"ok");
    let proxy = HttpProxyAdapter::new(&authority, "/api", 2_000, 1 << 20)
        .expect("proxy")
        .with_upstream_policy(ProxyUpstreamPolicy::SidecarLoopback)
        .with_virtual_host("example.com")
        .with_outbound_request_hook(Arc::new(|exchange| {
            exchange.headers.insert(String::from("x-added"), String::from("yes"));
            Ok(())
        }))
        .with_inbound_response_hook(Arc::new(|response| {
            response.status = 299;
            Ok(())
        }));
    let wrong_host = BTreeMap::from([(String::from("host"), String::from("other.example"))]);
    assert!(proxy.handle_http("GET", "/api/x", &[], &wrong_host, None).is_none(), "foreign host is not matched");
    assert!(!proxy.matches_http_headers(&wrong_host));
    let right_host = BTreeMap::from([(String::from("host"), String::from("example.com:8443"))]);
    assert!(proxy.matches_http_headers(&right_host), "hostname compare ignores the port without one on the domain side");
    let response = proxy.handle_http("GET", "/api/x", &[], &right_host, None).expect("matches").expect("forwards");
    assert_eq!(response.status, 299, "response modifier applied");
    let ported = HttpProxyAdapter::new(&authority, "/api", 2_000, 1 << 20).expect("proxy").with_upstream_policy(ProxyUpstreamPolicy::SidecarLoopback).with_virtual_host("example.com:8443");
    assert!(ported.matches_http_headers(&right_host), "domain with port matches the same authority");
    let other_port = BTreeMap::from([(String::from("host"), String::from("example.com:443"))]);
    assert!(!ported.matches_http_headers(&other_port), "domain with port rejects a different port");
}
