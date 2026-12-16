//! Unit tests for `http_proxy` forwarding and resolved failover.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::HttpProxyAdapter;
use crate::mux::HttpProtocolAdapter;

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
    let proxy = HttpProxyAdapter::new(&authority, "/api", 2_000, 1 << 20).expect("proxy");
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
        .expect("resolved proxy");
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
        .expect("resolved proxy");
    let failed = proxy
        .handle_http("POST", "/api/orders", b"payload", &BTreeMap::new(), None)
        .expect("matches prefix")
        .is_err();
    assert!(failed, "non-idempotent POST gets one attempt and fails on the dead authority");
    stop.store(true, Ordering::SeqCst);
    server.join().expect("upstream thread");
    assert_eq!(hits.load(Ordering::SeqCst), 0, "live upstream never received the POST");
}
