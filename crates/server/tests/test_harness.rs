//! Integration tests for `orion-facade`: SSRF/SPKI/UDS `PeerCredentials`, `SseClient`, and `TestHarness`.

use std::path::PathBuf;

use orion_contracts::test_util::Xoshiro256StarStar;
use orion_contracts::ErrorKind;
use orion_client::{ClientTarget, ClientTlsConfig, OutboundHttpClient, PinConfig, SseClient}; use orion_harness::{HarnessResponse, TestHarness, TokenForger};
use orion_security::SsrfPolicy;

#[test]
fn outbound_client_enforces_ssrf_unix_opt_in_and_spki_pinning() {
    let tls = ClientTlsConfig {
         client_cert_pem: None, client_key_pem: None, ca_pem: None,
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
            let creds = orion_mux::extract_unix_peer_credentials(&a).expect("peer cred");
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

#[test]
fn test_client_dispatches_rest_wss_sse_grpc_and_rejects_shutdown_complete() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("current-thread runtime")
        .block_on(async {
            let harness = TestHarness::new();
            let token = TokenForger::bearer_for("alice", "admin");
            let client = harness.client().with_bearer(token.clone());
            assert_eq!(client.bearer_token(), Some(token.as_str()));

            let rest = client
                .rest("GET", "/orders", b"", |method, path, _body| HarnessResponse {
                    status: 200,
                    headers: std::collections::BTreeMap::new(),
                    body: format!("{method}:{path}").into_bytes(),
                })
                .expect("rest");
            assert_eq!(rest.status, 200);
            assert_eq!(rest.body, b"GET:/orders");

            let wss = client
                .wss("/ws", &[b"ping".to_vec()], |path, frames| {
                    assert_eq!(path, "/ws");
                    frames.to_vec()
                })
                .expect("wss");
            assert_eq!(wss, vec![b"ping".to_vec()]);

            let sse = client
                .sse("/events", Some("42"), |path, last_id| {
                    vec![format!("{path}:{}", last_id.unwrap_or("none"))]
                })
                .expect("sse");
            assert_eq!(sse, vec![String::from("/events:42")]);

            let grpc = client
                .grpc("orders.v1.Orders", "Get", b"\x01\x02", |svc, m, req| HarnessResponse {
                    status: 0,
                    headers: std::collections::BTreeMap::new(),
                    body: format!("{svc}/{m}:{}", req.len()).into_bytes(),
                })
                .expect("grpc");
            assert_eq!(grpc.body, b"orders.v1.Orders/Get:2");

            let shutdown_flag = harness.shutdown_handle();
            harness.shutdown().await;
            assert!(shutdown_flag.load(std::sync::atomic::Ordering::Acquire));

            let closed = TestHarness::new();
            let flag = closed.shutdown_handle();
            let _ = closed.drain(10).await;
            assert!(flag.load(std::sync::atomic::Ordering::Acquire));
        });
}

#[test]
fn test_harness_rejects_wss_sse_grpc_when_shutdown_flag_is_set() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("current-thread runtime")
        .block_on(async {
            let harness = TestHarness::new();
            let flag = harness.shutdown_handle();
            flag.store(true, std::sync::atomic::Ordering::Release);

            assert_eq!(
                harness
                    .request_wss("/ws", &[], |_, _| Vec::new())
                    .unwrap_err()
                    .code(),
                "HARNESS_SHUT_DOWN"
            );
            assert_eq!(
                harness
                    .request_sse("/events", None, |_, _| Vec::new())
                    .unwrap_err()
                    .code(),
                "HARNESS_SHUT_DOWN"
            );
            assert_eq!(
                harness
                    .request_grpc("svc", "m", b"", |_, _, _| HarnessResponse {
                        status: 0,
                        headers: std::collections::BTreeMap::new(),
                        body: Vec::new(),
                    })
                    .unwrap_err()
                    .code(),
                "HARNESS_SHUT_DOWN"
            );
            harness.shutdown().await;
        });
}

#[cfg(feature = "outbound-sse")]
#[test]
fn test_client_sse_preserves_colon_payloads_and_multiline_data() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("current-thread runtime")
        .block_on(async {
            let harness = TestHarness::new();
            let metric = harness
                .request_sse("/metrics", None, |_, _| vec!["metadata: ok".to_owned()])
                .expect("metric event");
            assert_eq!(metric, vec!["metadata: ok".to_owned()]);

            let multiline = harness
                .request_sse("/log", None, |_, _| vec!["a\nb".to_owned()])
                .expect("multiline event");
            assert_eq!(multiline, vec!["a\nb".to_owned()]);
            harness.shutdown().await;
        });
}

#[cfg(feature = "grpc")]
#[test]
fn harness_grpc_rejects_oversized_frame_through_real_codec() {
    let harness = TestHarness::new();
    let oversized = vec![0_u8; orion_transport_grpc::DEFAULT_MAX_GRPC_MESSAGE_BYTES + 1];
    let error = harness
        .request_grpc("svc", "method", &oversized, |_, _, _| HarnessResponse {
            status: 0,
            headers: std::collections::BTreeMap::new(),
            body: Vec::new(),
        })
        .expect_err("oversized frame must be rejected");
    assert_eq!(error.code(), "HARNESS_GRPC_FRAME");
}

#[test]
fn outbound_response_guards_location_content_type_and_gzip() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    use orion_codec::GzipStreamEncoder;

    let mut valid = GzipStreamEncoder::new();
    valid.write(b"ok");
    let mut bomb = GzipStreamEncoder::new();
    bomb.write(&vec![b'A'; 4_096]);
    let responses: Vec<Vec<u8>> = vec![
        b"HTTP/1.1 302 Found\r\nLocation: https://ok.example/\r\n\r\n".to_vec(),
        b"HTTP/1.1 302 Found\r\nLocation: https://ok.example/%0d%0aX:1\r\n\r\n".to_vec(),
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nbody".to_vec(),
        [
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\n\r\n".as_slice(),
            valid.finish().as_slice(),
        ]
        .concat(),
        [
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\n\r\n".as_slice(),
            bomb.finish().as_slice(),
        ]
        .concat(),
    ];
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    let addr = listener.local_addr().expect("local addr");
    let server = thread::spawn(move || {
        for response in responses {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buf = [0_u8; 1_024];
            let _ = stream.read(&mut buf).expect("read request");
            stream.write_all(&response).expect("write response");
        }
    });
    let client = OutboundHttpClient::new(
        SsrfPolicy {
            allow_plain_http: true,
            allow_private_ips: true,
            allow_loopback: true,
        },
        ClientTlsConfig::default(),
    );
    let fetch = |path: &str, cap: u64| {
        client.fetch(&ClientTarget::Url(format!("http://{addr}/{path}")), cap, 2_000)
    };
    assert_eq!(fetch("safe", 1_024).unwrap_err().code(), "FACADE_REDIRECT_BLOCKED");
    assert_eq!(fetch("injected", 1_024).unwrap_err().code(), "FACADE_LOCATION_UNSAFE");
    assert_eq!(fetch("html", 1_024).unwrap_err().code(), "FACADE_CONTENT_TYPE_REJECTED");
    assert_eq!(fetch("gzip-ok", 8).expect("valid gzip"), b"ok");
    assert_eq!(fetch("gzip-bomb", 8).unwrap_err().code(), "FACADE_GZIP_BOMB");
    server.join().expect("server");
}
