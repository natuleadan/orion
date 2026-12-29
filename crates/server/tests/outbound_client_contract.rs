//! Outbound redirect, cookie, header purge, idempotency, and limit contracts.

use std::io::{Read as _, Write as _};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use orion_client::request_descriptor::{OutboundVerb, RequestDescriptor};
use orion_client::{ClientTlsConfig, OutboundHttpClient, RedirectPolicy};
use orion_resilience::RetryPolicy;

fn client() -> OutboundHttpClient {
    OutboundHttpClient::new(
        orion_security::SsrfPolicy { allow_plain_http: true, allow_loopback: true, allow_private_ips: true },
        ClientTlsConfig::default(),
    )
}

fn serve_once(reply: Vec<u8>) -> (String, Arc<Mutex<Vec<String>>>, std::thread::JoinHandle<()>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&captured);
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        stream.set_read_timeout(Some(Duration::from_secs(2))).ok();
        let mut received = Vec::new();
        let mut chunk = [0_u8; 1024];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(count) => received.extend_from_slice(&chunk[..count]),
            }
            if let Some(split) = received.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&received[..split]).to_lowercase();
                let wanted = head
                    .split("content-length:")
                    .nth(1)
                    .and_then(|rest| rest.lines().next())
                    .and_then(|value| value.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                if received.len() >= split + 4 + wanted {
                    break;
                }
            }
        }
        sink.lock().expect("captured").push(String::from_utf8_lossy(&received).into_owned());
        let _ = stream.write_all(&reply);
    });
    (format!("http://127.0.0.1:{port}"), captured, handle)
}

fn response(status: &str, body: &str, extra: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\n{extra}Connection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

#[test]
fn send_descriptor_follows_bounded_redirect_and_purges_sensitive_headers() {
    let (target, target_captured, target_server) = serve_once(response("200 OK", "ok", ""));
    let (origin, origin_captured, origin_server) = serve_once(response(
        "302 Found",
        "",
        &format!("Location: {target}/next\r\n"),
    ));
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime");
    let client = client().with_redirect_policy(RedirectPolicy::BoundedFollow { max_hops: 1 });
    let mut descriptor = RequestDescriptor::new(OutboundVerb::Get, format!("{origin}/start"));
    for (name, value) in [
        ("authorization", "Bearer secret"),
        ("cookie", "sid=secret"),
        ("proxy-authorization", "Basic secret"),
        ("x-api-key", "key-secret"),
        ("x-auth-token", "auth-secret"),
        ("x-access-token", "access-secret"),
        ("x-trace", "keep-me"),
    ] {
        descriptor = descriptor.header(name, value);
    }
    let output = rt.block_on(client.send_descriptor(&descriptor)).expect("redirect followed");
    assert_eq!(output.status, 200);
    assert_eq!(output.payload, b"ok");
    origin_server.join().expect("origin server");
    target_server.join().expect("target server");
    assert_eq!(origin_captured.lock().expect("captured").len(), 1);
    let target_request = target_captured.lock().expect("captured").first().cloned().expect("target request");
    for sensitive in ["authorization:", "cookie:", "proxy-authorization:", "x-api-key:", "x-auth-token:", "x-access-token:"] {
        assert!(!target_request.to_lowercase().contains(sensitive), "cross-host request leaked {sensitive}: {target_request}");
    }
    assert!(target_request.to_lowercase().contains("x-trace: keep-me"), "non-sensitive header retained: {target_request}");
}

#[test]
fn send_descriptor_does_not_retry_post_by_default() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let accepts = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let accepts_server = Arc::clone(&accepts);
    let stop_server = Arc::clone(&stop);
    let server = std::thread::spawn(move || {
        listener.set_nonblocking(true).expect("nonblocking");
        while !stop_server.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    accepts_server.fetch_add(1, Ordering::SeqCst);
                    let _ = stream.set_nonblocking(false);
                    let mut received = Vec::new();
                    let mut chunk = [0_u8; 512];
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                    while let Ok(n) = stream.read(&mut chunk) {
                        if n == 0 { break; }
                        received.extend_from_slice(&chunk[..n]);
                        if received.windows(4).any(|w| w == b"\r\n\r\n") { break; }
                    }
                    let _ = stream.write_all(&response("500 Internal Server Error", "err", ""));
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => std::thread::yield_now(),
                Err(_) => break,
            }
        }
    });
    let descriptor = RequestDescriptor::new(OutboundVerb::Post, format!("http://127.0.0.1:{port}/orders"))
        .json_body("{}")
        .with_retry(RetryPolicy::new(2, 1, 10));
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime");
    let error = rt.block_on(client().send_descriptor(&descriptor)).expect_err("500 remains an error");
    assert_eq!(error.code(), "FACADE_HTTP_STATUS");
    for _ in 0..200 {
        if accepts.load(Ordering::SeqCst) > 0 { break; }
        std::thread::yield_now();
    }
    let count = accepts.load(Ordering::SeqCst);
    stop.store(true, Ordering::SeqCst);
    server.join().expect("server");
    assert_eq!(count, 1, "POST is not retried without an explicit predicate");
}

#[test]
fn max_response_bytes_caps_descriptor_payloads() {
    let (base, _captured, server) = serve_once(response("200 OK", &"x".repeat(64), ""));
    let descriptor = RequestDescriptor::new(OutboundVerb::Get, format!("{base}/big"));
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime");
    let capped = client().with_max_response_bytes(16);
    let error = rt.block_on(capped.send_descriptor(&descriptor)).expect_err("cap enforced");
    assert_eq!(error.code(), "FACADE_RESPONSE_TOO_LARGE");
    let _ = server.join();
    let (base, _captured, server) = serve_once(response("200 OK", &"x".repeat(64), ""));
    let descriptor = RequestDescriptor::new(OutboundVerb::Get, format!("{base}/big"));
    let ok = rt.block_on(client().send_descriptor(&descriptor)).expect("within default cap");
    assert_eq!(ok.payload.len(), 64);
    let _ = server.join();
}
