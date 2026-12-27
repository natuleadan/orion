//! Scenario, adversarial, and deterministic property tests for `orion-facade`.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::mpsc;
use std::thread;

use orion_contracts::ErrorKind;
use orion_contracts::test_util::Xoshiro256StarStar;
use orion_client::{ClientTarget, ClientTlsConfig, OutboundHttpClient, PinConfig}; use orion_harness::TestHarness;

#[test]
fn ssrf_rejections_emit_neutral_audit_records() {
    let policy = SsrfPolicy {
        allow_plain_http: true,
        allow_private_ips: false,
        allow_loopback: false,
    };
    let client = OutboundHttpClient::new(policy, ClientTlsConfig::default());
    assert!(client
        .validate_target(&ClientTarget::Url(String::from("http://127.0.0.1/admin")))
        .is_err());
    assert!(client
        .validate_target(&ClientTarget::Url(String::from("http://169.254.169.254/latest")))
        .is_err());
    let records = client.audit_records();
    assert_eq!(records.len(), 2);
    assert!(client.audit_head().is_some());
    let line = String::from_utf8_lossy(&records[0]);
    assert!(!line.contains("127.0.0.1"));
    assert!(!line.contains("169.254.169.254"));
}
use orion_security::SsrfPolicy;

#[test]
fn outbound_crlf_unix_gating_and_spki_property() {
    let ssrf = SsrfPolicy::default();
    let client = OutboundHttpClient::new(
        ssrf,
        ClientTlsConfig {
             client_cert_pem: None, client_key_pem: None, ca_pem: None,
            spki_pins: Some(PinConfig {
                allowed_pins: vec![String::from("sha256/expected-pin")],
            }),
        },
    );

    assert_eq!(
        client
            .validate_target(&ClientTarget::Unix(PathBuf::from("/run/orion/api.sock")))
            .unwrap_err()
            .kind(),
        ErrorKind::Forbidden
    );
    let unix_client = client.clone().allow_unix_sockets();
    assert!(
        unix_client
            .validate_target(&ClientTarget::Unix(PathBuf::from("/run/orion/api.sock")))
            .is_ok()
    );

    let err = client
        .fetch(&ClientTarget::Url(String::from("http://example.com/\r\nEvil: 1")), 1_024, 500)
        .unwrap_err();
    assert_eq!(err.code(), "SEC_CRLF_INJECTION");

    assert!(client.verify_spki("sha256/expected-pin").is_ok());
    let mut rng = Xoshiro256StarStar::from_env_or_default(0x00FA_CADE_5901);
    for _ in 0..1_000 {
        let wrong = format!("sha256/wrong-{}", rng.next_u64());
        assert_eq!(client.verify_spki(&wrong).unwrap_err().kind(), ErrorKind::Forbidden);
    }
}

#[test]
fn outbound_fetch_strips_fragment_separates_header_cap_and_blocks_redirects() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    let addr = listener.local_addr().expect("local addr");
    let (tx, rx) = mpsc::channel::<String>();

    let server = thread::spawn(move || {
        for idx in 0..2 {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buf = [0_u8; 1024];
            let read = stream.read(&mut buf).expect("read");
            let req = String::from_utf8_lossy(&buf[..read]).into_owned();
            tx.send(req).expect("send req");
            if idx == 0 {
                let resp = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nX-Pad: abcdefghijklmnop\r\n\r\nbody";
                stream.write_all(resp.as_bytes()).expect("write 200");
            } else {
                let resp = "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/\r\n\r\n";
                stream.write_all(resp.as_bytes()).expect("write 302");
            }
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
 // Body cap = 4 bytes even though headers are > 40 bytes.
    let body = client
        .fetch(
            &ClientTarget::Url(format!("http://{addr}/items?q=1#secret-fragment")),
            4,
            2_000,
        )
        .expect("200 body within 4-byte cap");
    assert_eq!(body, b"body");

    let first_req = rx.recv().expect("req 1");
    assert!(first_req.starts_with("GET /items?q=1 HTTP/1.1\r\n"));
    assert!(!first_req.contains("secret-fragment"));

    let redirect_err = client
        .fetch(&ClientTarget::Url(format!("http://{addr}/redirect")), 1_024, 2_000)
        .unwrap_err();
    assert_eq!(redirect_err.code(), "FACADE_REDIRECT_BLOCKED");

    server.join().expect("server thread");
}

#[test]
fn test_harness_drain_aborts_leaked_tasks() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("tokio runtime");
    rt.block_on(async {
        let mut harness = TestHarness::default();
        harness.spawn_tracked(async {
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        });
        let err = harness.drain(10).await.unwrap_err();
        assert_eq!(err.code(), "FACADE_HARNESS_TASK_LEAK");
    });
}

#[cfg(feature = "data")]
#[test]
fn facade_data_feature_exposes_unit_of_work_and_driver() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use orion_contracts::UnitOfWork;
    use orion_server::data::{DataValue, DriverKind, DriverPort, InMemoryDriver, InMemoryUnitOfWork};

    let driver = InMemoryDriver::default();
    assert_eq!(driver.driver_kind(), DriverKind::Relational);
    let mut row = std::collections::BTreeMap::new();
    row.insert(String::from("id"), DataValue::I64(1));
    driver.insert_row("orders", row).expect("insert row");

    let committed = Arc::new(AtomicBool::new(false));
    let rolled_back = Arc::new(AtomicBool::new(false));
    let uow = InMemoryUnitOfWork::with_flags(Arc::clone(&committed), Arc::clone(&rolled_back));
    assert_eq!(uow.tx_tag(), "in-memory-tx");

    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("tokio runtime");
    rt.block_on(async {
        Box::new(uow).commit().await.expect("commit uow");
    });
    assert!(committed.load(Ordering::Acquire));
    assert!(!rolled_back.load(Ordering::Acquire));
}
