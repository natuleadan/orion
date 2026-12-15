#![cfg(all(feature = "resilience", feature = "outbound-http"))]
#![allow(missing_docs, reason = "integration test")]

use std::io::{Read as _, Write as _};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use orion_contracts::ErrorKind;
use orion_facade::{ClientTlsConfig, OutboundHttpClient, ResilientClient};
use orion_security::SsrfPolicy;

fn spawn_server(delay_ms: u64) -> (String, Arc<Mutex<Vec<String>>>, Arc<AtomicBool>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind server");
    listener.set_nonblocking(true).expect("nonblocking");
    let endpoint = format!("127.0.0.1:{}", listener.local_addr().expect("addr").port());
    let captured: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_writer = Arc::clone(&captured);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = Arc::clone(&stop);
    std::thread::spawn(move || {
        while !stop_thread.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = Vec::new();
                    let mut chunk = [0_u8; 1024];
                    loop {
                        match stream.read(&mut chunk) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                buf.extend_from_slice(&chunk[..n]);
                                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                    break;
                                }
                            }
                        }
                    }
                    captured_writer
                        .lock()
                        .expect("captured lock")
                        .push(String::from_utf8_lossy(&buf).into_owned());
                    if delay_ms > 0 {
                        std::thread::sleep(Duration::from_millis(delay_ms));
                    }
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                    );
                }
                Err(ref err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    (endpoint, captured, stop)
}

fn loopback_resilient(endpoint: String, timeout_ms: u64) -> ResilientClient {
    let client = Arc::new(OutboundHttpClient::new(
        SsrfPolicy {
            allow_plain_http: true,
            allow_loopback: true,
            allow_private_ips: true,
        },
        ClientTlsConfig::default(),
    ));
    ResilientClient::new(client, vec![endpoint], 7, timeout_ms, 1024 * 1024)
}

#[tokio::test]
async fn fetch_propagates_traceparent_and_returns_body() {
    let (endpoint, captured, stop) = spawn_server(0);
    let client = loopback_resilient(endpoint, 5_000);
    let body = client
        .fetch(
            "GET",
            "/ping",
            &[],
            &[],
            Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
        )
        .await
        .expect("fetch succeeds");
    assert_eq!(body, b"ok");
    let requests = captured.lock().expect("captured lock");
    assert_eq!(requests.len(), 1, "exactly one upstream request");
    assert!(
        requests[0]
            .to_ascii_lowercase()
            .contains("traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
        "traceparent must reach the upstream: {}",
        requests[0]
    );
    stop.store(true, Ordering::Relaxed);
}

#[tokio::test]
async fn fetch_times_out_against_slow_upstream() {
    let (endpoint, _captured, stop) = spawn_server(500);
    let client = loopback_resilient(endpoint, 80);
    let err = client
        .fetch("GET", "/slow", &[], &[], None)
        .await
        .expect_err("slow upstream must time out");
    assert_eq!(err.kind(), ErrorKind::Timeout);
    assert_eq!(err.code(), "RESILIENT_CLIENT_TIMEOUT");
    stop.store(true, Ordering::Relaxed);
}

#[tokio::test]
async fn fetch_rejects_path_without_leading_slash() {
    let (endpoint, _captured, stop) = spawn_server(0);
    let client = loopback_resilient(endpoint, 5_000);
    let err = client
        .fetch("GET", "ping", &[], &[], None)
        .await
        .expect_err("path must start with slash");
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    assert_eq!(err.code(), "RESILIENT_CLIENT_PATH_INVALID");
    stop.store(true, Ordering::Relaxed);
}
