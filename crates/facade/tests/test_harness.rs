//! Integration tests for `orion-facade`: SSRF/SPKI/UDS `PeerCredentials`, `SseClient`, and `TestHarness`.

use std::path::PathBuf;

use orion_contracts::ErrorKind;
use orion_facade::{
    ClientTarget, ClientTlsConfig, OutboundHttpClient, PinConfig, SseClient, TestHarness,
};
use orion_security::SsrfPolicy;

#[test]
fn outbound_client_enforces_ssrf_unix_opt_in_and_spki_pinning() {
    let tls = ClientTlsConfig {
        ca_pem: None,
        spki_pins: Some(PinConfig {
            allowed_pins: vec![String::from("sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")],
        }),
    };
    let client = OutboundHttpClient::new(SsrfPolicy::default(), tls.clone());

    assert!(
        client
            .validate_target(&ClientTarget::Url(String::from("https://api.example.com/v1")))
            .is_ok()
    );
    assert_eq!(
        client
            .validate_target(&ClientTarget::Url(String::from("https://169.254.169.254/")))
            .unwrap_err()
            .kind(),
        ErrorKind::Forbidden
    );
    assert_eq!(
        client
            .validate_target(&ClientTarget::Unix(PathBuf::from("/var/run/orion.sock")))
            .unwrap_err()
            .kind(),
        ErrorKind::Forbidden
    );

    let unix_client = OutboundHttpClient::new(SsrfPolicy::default(), tls).allow_unix_sockets();
    assert!(
        unix_client
            .validate_target(&ClientTarget::Unix(PathBuf::from("/var/run/orion.sock")))
            .is_ok()
    );

    unix_client
        .verify_spki("sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
        .expect("matching pin");
    assert_eq!(
        unix_client.verify_spki("sha256/MITM").unwrap_err().kind(),
        ErrorKind::Forbidden
    );
}

#[test]
fn sse_client_tracks_last_event_id_and_reconnect_backoff() {
    let mut sse = SseClient::new(4_096, 100, 1_000, 3);
    let evs = sse
        .push_bytes(b"id: 77\nevent: tick\ndata: ok\n\n")
        .expect("sse");
    assert_eq!(evs.len(), 1);
    assert_eq!(sse.last_event_id(), Some("77"));
    assert_eq!(sse.next_reconnect_delay_ms(), Some(100));
    assert_eq!(sse.next_reconnect_delay_ms(), Some(200));
}

#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn unix_stream_peer_credentials_and_zero_leak_harness_shutdown() {
    let (a, _b) = tokio::net::UnixStream::pair().expect("uds pair");
    let creds = orion_facade::extract_unix_peer_credentials(&a).expect("peer cred");
    assert!(creds.pid.is_some() || creds.uid < u32::MAX);

    let mut harness = TestHarness::new().with_override("mode", "isolated");
    assert_eq!(harness.get_override("mode"), Some("isolated"));
    let mut rx = harness.subscribe_shutdown();
    harness.spawn_tracked(async move {
        let _ = rx.changed().await;
    });
    harness.shutdown().await;
}
