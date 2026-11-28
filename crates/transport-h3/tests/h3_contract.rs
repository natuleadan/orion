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
