//! Integration tests for `OtlpHttpSink` over `OutboundHttpClient`.

use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::sync::Arc;

use orion_contracts::LogSink as _;
use orion_server::observability::OtlpHttpSink;
use orion_client::{ClientTlsConfig, OutboundHttpClient};
use orion_security::SsrfPolicy;

fn spawn_single_response(status_line: &'static str) -> (u16, std::sync::mpsc::Receiver<String>, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().expect("addr").port();
    let (tx, rx) = std::sync::mpsc::channel();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        stream.set_read_timeout(Some(std::time::Duration::from_secs(2))).expect("timeout");
        let mut buf = [0_u8; 4_096];
        let mut collected = Vec::new();
        loop {
            match stream.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    collected.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&collected);
                    if let Some((head, body)) = text.split_once("\r\n\r\n") {
                        let cl = head
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length").then(|| v.trim().parse::<usize>().ok())?
                            })
                            .unwrap_or(0);
                        if body.len() >= cl {
                            break;
                        }
                    }
                }
            }
        }
        let _ = tx.send(String::from_utf8_lossy(&collected).into_owned());
        let resp = format!("HTTP/1.1 {status_line}\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok");
        let _ = stream.write_all(resp.as_bytes());
    });
    (port, rx, handle)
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
fn otlp_http_sink_posts_json_batch_and_counts_failures() {
    let payload = r#"{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"orders"}}]}}]}"#;
    let (port, rx, server) = spawn_single_response("200 OK");
    let sink = Arc::new(
        OtlpHttpSink::new(loopback_client(), format!("http://127.0.0.1:{port}/v1/traces"))
            .with_header("x-tenant", "acme"),
    );
    sink.emit(payload);
    let req = rx.recv_timeout(std::time::Duration::from_secs(2)).expect("received request");
    server.join().expect("server joined");
    assert!(req.starts_with("POST /v1/traces HTTP/1.1"), "POST path: {req}");
    assert!(req.to_ascii_lowercase().contains("content-type: application/json"), "json ct: {req}");
    assert!(req.to_ascii_lowercase().contains("x-tenant: acme"), "custom header: {req}");
    assert!(req.contains("\"service.name\",\"value\":{\"stringValue\":\"orders\"}"), "otlp body: {req}");
    assert_eq!(sink.failures(), 0, "200 OK records zero failures");

    let (err_port, _err_rx, err_server) = spawn_single_response("500 Internal Server Error");
    let err_sink = Arc::new(OtlpHttpSink::new(
        loopback_client(),
        format!("http://127.0.0.1:{err_port}/v1/traces"),
    ));
    err_sink.emit(payload);
    err_server.join().expect("err server joined");
    assert_eq!(err_sink.failures(), 1, "500 response increments failures without erroring");
}
