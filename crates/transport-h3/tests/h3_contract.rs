//! Integration, adversarial, and binary corpus replay tests for `orion-transport-h3`.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;

use http::StatusCode;
use orion_contracts::ErrorKind;
use orion_transport_h3::{
    AltSvcConfig, BindAddress, BindAddressUdp, EarlyDataDecision, HandshakePhase, MigrationPolicy,
    QpackGuard, QuicConnectionState, decode_quic_varint, encode_goaway_frame,
    evaluate_zero_rtt, evaluate_zero_rtt_response, fuzz_parse_h3,
};

#[test]
fn udp_bind_alt_svc_http_header_and_zero_rtt_425_response() {
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
    let bind = BindAddress::Udp(BindAddressUdp { addr });
    assert!(matches!(bind, BindAddress::Udp(u) if u.addr.port() == 443));

    let alt_svc = AltSvcConfig {
        port: 443,
        max_age_secs: 86_400,
    };
    let (hname, hval) = alt_svc.to_http_header().expect("alt-svc header");
    assert_eq!(hname.as_str(), "alt-svc");
    assert_eq!(hval.to_str().expect("str"), "h3=\":443\"; ma=86400");

    assert_eq!(
        evaluate_zero_rtt("GET", HandshakePhase::EarlyData0Rtt),
        EarlyDataDecision::Allowed
    );
    assert!(evaluate_zero_rtt_response("HEAD", HandshakePhase::EarlyData0Rtt).is_ok());
    let post_resp = evaluate_zero_rtt_response("POST", HandshakePhase::EarlyData0Rtt)
        .expect_err("POST on 0-RTT must emit 425");
    assert_eq!(post_resp.status(), StatusCode::TOO_EARLY);
    assert!(evaluate_zero_rtt_response("POST", HandshakePhase::Completed1Rtt).is_ok());
}

#[test]
fn qpack_431_migration_policy_idle_timeout_and_goaway_drain() {
    let guard = QpackGuard {
        max_field_section_size: 32,
    };
    let ok_block = [5, b':', b'p', b'a', b't', b'h', 7, b'/', b'h', b'e', b'a', b'l', b't', b'h'];
    let decoded = guard.decode_and_check_headers(&ok_block).expect("valid qpack");
    assert_eq!(decoded, vec![(String::from(":path"), String::from("/health"))]);

    let too_big = vec![0x61; 33];
    let err_resp = guard
        .decode_and_check_headers(&too_big)
        .expect_err("oversized header block must emit 431");
    assert_eq!(err_resp.status(), StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);

    let initial = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 5000);
    let migrated = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 5001);
    let mut denied = QuicConnectionState::new(initial)
        .with_connection_id(99)
        .with_migration_policy(MigrationPolicy::Deny)
        .with_idle_timeout_ms(1_000);
    assert_eq!(denied.connection_id(), 99);
    assert_eq!(
        denied.try_migrate_peer(migrated).expect_err("denied").kind(),
        ErrorKind::Forbidden
    );
    denied.touch(100);
    assert!(!denied.is_idle_expired(1_099));
    assert!(denied.is_idle_expired(1_100));

    let mut state = QuicConnectionState::new(initial);
    state.migrate_peer(migrated);
    assert_eq!(state.peer_addr(), migrated);
    assert_eq!(state.migration_count(), 1);

    state.accept_stream(0).expect("stream 0 accepted");
    let timeout_err = state.drain(4, 100, 100).expect_err("active stream timeout");
    assert_eq!(timeout_err.kind(), ErrorKind::Timeout);
    state.finish_stream();
    let frame = state.drain(4, 100, 10).expect("goaway frame");
    assert_eq!(frame, encode_goaway_frame(4).expect("encode"));
    assert!(state.is_drained());
    assert!(state.accept_stream(8).is_err());
}

#[test]
#[cfg(feature = "http3")]
fn quinn_endpoint_transport_config_builds_cleanly() {
    use orion_transport_h3::quic::{QuicEndpointConfig, default_alpn};

    assert_eq!(default_alpn(), b"h3");
    let cfg = QuicEndpointConfig::default();
    assert!(cfg.build_transport_config().is_ok());
}

#[cfg(feature = "http3")]
#[derive(Debug)]
struct PinnedTestCertVerifier {
    expected_der: Vec<u8>,
    provider: std::sync::Arc<rustls::crypto::CryptoProvider>,
}

#[cfg(feature = "http3")]
impl rustls::client::danger::ServerCertVerifier for PinnedTestCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls_pki_types::CertificateDer<'_>,
        _intermediates: &[rustls_pki_types::CertificateDer<'_>],
        _server_name: &rustls_pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if end_entity.as_ref() == self.expected_der.as_slice() {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(feature = "http3")]
fn ephemeral_server_identity() -> (Vec<u8>, Vec<u8>) {
    let dir = std::env::temp_dir().join(format!("orion-tls-ephemeral-{}", std::process::id()));
    fs::create_dir_all(&dir).expect("ephemeral tls dir");
    let config_path = dir.join("openssl.cnf");
    fs::write(
        &config_path,
        "[req]\ndistinguished_name = dn\nx509_extensions = v3_ext\nprompt = no\n[dn]\nCN = localhost\n[v3_ext]\nsubjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid:always\nbasicConstraints = CA:true\nkeyUsage = digitalSignature, keyEncipherment\nsubjectAltName = DNS:localhost, IP:127.0.0.1\n",
    )
    .expect("openssl config");
    let key_path = dir.join("key.pem");
    let cert_path = dir.join("cert.pem");
    let output = std::process::Command::new("openssl")
        .args([
            "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", key_path.to_str().expect("key path utf8"),
            "-out", cert_path.to_str().expect("cert path utf8"),
            "-days", "1", "-nodes", "-config", config_path.to_str().expect("config path utf8"),
        ])
        .output()
        .expect("openssl must be available for ephemeral test identity");
    assert!(
        output.status.success(),
        "openssl identity generation failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let cert = fs::read(&cert_path).expect("ephemeral cert");
    let key = fs::read(&key_path).expect("ephemeral key");
    let _ = fs::remove_dir_all(&dir);
    (cert, key)
}

#[test]
#[cfg(feature = "http3")]
fn quic_h3_server_loopback_handshake_and_request() {
    use std::sync::Arc;

    use bytes::{Buf, Bytes};
    use http::{Request, Response};
    use orion_transport_h3::quic::{QuicEndpointConfig, QuicServer};
    use rustls_pki_types::CertificateDer;
    use rustls_pki_types::pem::PemObject;

    let (cert_pem, key_pem) = ephemeral_server_identity();
    let cert_der = CertificateDer::from_pem_slice(&cert_pem)
        .expect("parse cert")
        .as_ref()
        .to_vec();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    rt.block_on(async move {
        let cfg = QuicEndpointConfig {
            bind: BindAddressUdp {
                addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            },
            ..QuicEndpointConfig::default()
        };
        let server = Arc::new(QuicServer::bind(&cfg, &cert_pem, &key_pem).expect("bind quic server"));
        let addr = server.local_addr();

        let server_task = tokio::spawn({
            let server = Arc::clone(&server);
            async move {
                let mut h3_conn = server.accept_one_h3().await.expect("accept h3");
                while let Ok(Some(resolver)) = h3_conn.accept().await {
                    let (_req, mut stream) = resolver.resolve_request().await.expect("resolve req");
                    let (hname, hval) = (AltSvcConfig {
                        port: addr.port(),
                        max_age_secs: 300,
                    })
                    .to_http_header()
                    .expect("alt-svc");
                    let mut resp = Response::builder()
                        .status(StatusCode::OK)
                        .body(())
                        .expect("resp");
                    resp.headers_mut().insert(hname, hval);
                    stream.send_response(resp).await.expect("send_response");
                    stream.send_data(Bytes::from_static(b"h3-ok")).await.expect("send_data");
                    stream.finish().await.expect("finish");
                }
            }
        });

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = Arc::new(PinnedTestCertVerifier {
            expected_der: cert_der,
            provider: Arc::clone(&provider),
        });
        let mut client_tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("tls13")
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        client_tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic_client_cfg = quinn::crypto::rustls::QuicClientConfig::try_from(client_tls)
            .expect("quic client tls");
        let mut client_ep = quinn::Endpoint::client(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .expect("client endpoint");
        client_ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_client_cfg)));

        let quic_conn = client_ep
            .connect(addr, "localhost")
            .expect("connect")
            .await
            .expect("handshake");
        let (mut driver, mut send_req) = h3::client::new(h3_quinn::Connection::new(quic_conn))
            .await
            .expect("h3 client");
        let driver_task = tokio::spawn(async move {
            futures_util_poll_fn_or_wait(&mut driver).await;
        });

        let req = Request::builder()
            .method("GET")
            .uri("https://localhost/health")
            .body(())
            .expect("req");
        let mut req_stream = send_req.send_request(req).await.expect("send_request");
        req_stream.finish().await.expect("finish req");
        let resp = req_stream.recv_response().await.expect("recv_response");
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().contains_key("alt-svc"));
        let mut body = Vec::new();
        while let Some(mut chunk) = req_stream.recv_data().await.expect("recv_data") {
            let len = chunk.remaining();
            body.extend_from_slice(chunk.chunk());
            chunk.advance(len);
        }
        assert_eq!(body, b"h3-ok");

        server.close();
        client_ep.close(quinn::VarInt::from_u32(0), b"done");
        tokio::time::timeout(std::time::Duration::from_secs(5), server_task).await.expect("server task must finish before the deadline").expect("server task must not panic");
        driver_task.abort();
    });
}

#[cfg(feature = "http3")]
async fn futures_util_poll_fn_or_wait(
    driver: &mut h3::client::Connection<h3_quinn::Connection, bytes::Bytes>,
) {
    let _ = core::future::poll_fn(|cx| driver.poll_close(cx)).await;
}

#[test]
fn replays_frozen_h3_corpus_with_per_seed_assertions() {
    let corpus_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/h3");
    let mut count = 0_usize;
    for entry in fs::read_dir(&corpus_dir).expect("read h3 corpus").flatten() {
        if entry.path().is_file() {
            let bytes = fs::read(entry.path()).expect("read h3 seed");
            fuzz_parse_h3(&bytes);
            count += 1;
        }
    }
    assert!(count >= 3, "expected >= 3 frozen h3 corpus seeds");

    let goaway = fs::read(corpus_dir.join("seed_01_goaway.bin")).expect("seed_01");
    assert_eq!(decode_quic_varint(&goaway).expect("type"), (0x07, 1));
    assert_eq!(goaway, encode_goaway_frame(4).expect("goaway"));

    let qpack = fs::read(corpus_dir.join("seed_02_qpack_headers.bin")).expect("seed_02");
    let headers = QpackGuard::default()
        .decode_and_check_headers(&qpack)
        .expect("qpack headers");
    assert_eq!(headers, vec![(String::from(":path"), String::from("/health"))]);

    let trunc = fs::read(corpus_dir.join("seed_03_truncated_varint.bin")).expect("seed_03");
    assert!(decode_quic_varint(&trunc).is_err());
}
