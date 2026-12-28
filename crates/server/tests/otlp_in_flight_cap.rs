//! Verifies the in-flight export cap of the OTLP/HTTP sink under Tokio.

#![cfg(feature = "resilience")]

use std::net::TcpListener;
use std::sync::mpsc;
use std::time::Duration;

use orion_client::{ClientTlsConfig, OutboundHttpClient};
use orion_contracts::LogSink;
use orion_security::SsrfPolicy;
use orion_server::observability::OtlpHttpSink;

#[tokio::test]
async fn otlp_sink_caps_in_flight_exports_under_tokio() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind collector");
    let port = listener.local_addr().expect("addr").port();
    let (accepted_tx, accepted_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let collector = std::thread::spawn(move || {
        let mut held = Vec::new();
        for _ in 0..16 {
            let (stream, _) = listener.accept().expect("accept export");
            held.push(stream);
            accepted_tx.send(()).expect("signal export");
        }
        let _ = release_rx.recv();
        drop(held);
    });
    let ssrf = SsrfPolicy { allow_plain_http: true, allow_loopback: true, allow_private_ips: true };
    let client = OutboundHttpClient::new(ssrf, ClientTlsConfig::default());
    let sink = OtlpHttpSink::new(client, format!("http://127.0.0.1:{port}/v1/traces"))
        .with_timeout_ms(2_000);
    for index in 0..16 {
        sink.emit(&format!("{{\"export\":{index}}}"));
    }
    for _ in 0..16 {
        accepted_rx.recv_timeout(Duration::from_secs(2)).expect("all 16 exports reached collector");
    }
    assert_eq!(sink.failures(), 0, "16 in-flight exports accepted");
    sink.emit("{\"export\":16}");
    assert_eq!(sink.failures(), 1, "17th export refused while 16 remain in flight");
    let _ = release_tx.send(());
    collector.join().expect("collector thread stops");
}
