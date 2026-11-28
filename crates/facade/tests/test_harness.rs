//! Integration tests for `orion-facade`: SSRF/SPKI/UDS `PeerCredentials`, `SseClient`, and `TestHarness`.

use std::path::PathBuf;

use orion_contracts::test_util::Xoshiro256StarStar;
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
#[test]
fn unix_stream_peer_credentials_and_zero_leak_harness_shutdown() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("current-thread runtime")
        .block_on(async {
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
        });
}

#[test]
fn outbound_fetch_pins_verified_address_and_delivers_bounded_body() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback listener");
    let port = listener.local_addr().expect("local addr").port();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let mut request = [0_u8; 1_024];
        let _ = stream.read(&mut request);
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong")
            .expect("response");
    });
    let policy = SsrfPolicy {
        allow_plain_http: true,
        allow_private_ips: true,
        allow_loopback: true,
    };
    let client = OutboundHttpClient::new(policy, ClientTlsConfig::default());
    let url = format!("http://127.0.0.1:{port}/ping");
    assert_eq!(
        client.fetch(&ClientTarget::Url(url), 1_024, 2_000).expect("fetch"),
        b"pong"
    );
    server.join().expect("server thread");
    assert_eq!(
        client
            .fetch(
                &ClientTarget::Url(String::from("https://api.example.com/v1")),
                1_024,
                100
            )
            .unwrap_err()
            .kind(),
        ErrorKind::Forbidden
    );
    assert_eq!(
        client
            .fetch(
                &ClientTarget::Url(String::from("http://127.0.0.1:1?x=1")),
                1_024,
                100
            )
            .unwrap_err()
            .kind(),
        ErrorKind::Unavailable
    );
}

#[test]
fn spki_pin_decisions_match_membership_under_fixed_seed() {
    let allowed = String::from("sha256/allowed");
    let pins = PinConfig {
        allowed_pins: vec![allowed.clone()],
    };
    let mut rng = Xoshiro256StarStar::from_env_or_default(0xfa_0000_0001);
    for _ in 0..128 {
        let candidate = if rng.next_bool() {
            allowed.clone()
        } else {
            format!("sha256/{}", rng.next_alphanumeric(12))
        };
        assert_eq!(pins.verify_fingerprint(&candidate).is_ok(), candidate == allowed);
    }
}

#[test]
fn harness_drain_reports_leaks_instead_of_hanging() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("current-thread runtime")
        .block_on(async {
            let mut harness = TestHarness::new();
            for _ in 0..2 {
                harness.spawn_tracked(async {
                    loop {
                        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                    }
                });
            }
            assert_eq!(
                harness.drain(20).await.unwrap_err().kind(),
                ErrorKind::Unavailable
            );
        });
}
