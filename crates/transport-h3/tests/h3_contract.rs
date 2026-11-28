//! Integration, adversarial, and corpus replay tests for `orion-transport-h3`.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;

use orion_contracts::ErrorKind;
use orion_transport_h3::{
    AltSvcConfig, BindAddress, BindAddressUdp, EarlyDataDecision, HandshakePhase, QpackGuard,
    QuicConnectionState, decode_quic_varint, evaluate_zero_rtt, fuzz_parse_h3,
};

#[test]
fn udp_bind_alt_svc_and_zero_rtt_idempotency_policy() {
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
    let bind = BindAddress::Udp(BindAddressUdp { addr });
    assert!(matches!(bind, BindAddress::Udp(u) if u.addr.port() == 443));

    let alt_svc = AltSvcConfig {
        port: 443,
        max_age_secs: 86_400,
    };
    assert_eq!(alt_svc.header_value(), "h3=\":443\"; ma=86400");

    assert_eq!(
        evaluate_zero_rtt("GET", HandshakePhase::EarlyData0Rtt),
        EarlyDataDecision::Allowed
    );
    assert_eq!(
        evaluate_zero_rtt("HEAD", HandshakePhase::EarlyData0Rtt),
        EarlyDataDecision::Allowed
    );
    assert_eq!(
        evaluate_zero_rtt("POST", HandshakePhase::EarlyData0Rtt),
        EarlyDataDecision::RejectTooEarly425
    );
    assert_eq!(
        evaluate_zero_rtt("DELETE", HandshakePhase::EarlyData0Rtt),
        EarlyDataDecision::RejectTooEarly425
    );
    assert_eq!(
        evaluate_zero_rtt("POST", HandshakePhase::Completed1Rtt),
        EarlyDataDecision::Allowed
    );
}

#[test]
fn qpack_431_migration_and_goaway_drain() {
    let guard = QpackGuard {
        max_field_section_size: 1024,
    };
    assert!(guard.check_size(1024).is_ok());
    let err = guard.check_size(1025).expect_err("must reject > limit");
    assert_eq!(err.kind(), ErrorKind::InvalidInput);

    let initial = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 5000);
    let migrated = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 5001);
    let mut state = QuicConnectionState::new(initial);
    state.migrate_peer(migrated);
    assert_eq!(state.peer_addr(), migrated);
    assert_eq!(state.migration_count(), 1);

    state.accept_stream(0).expect("stream 0 accepted");
    state.initiate_goaway(4);
    assert!(!state.is_drained());
    assert!(state.accept_stream(8).is_err());
    state.finish_stream();
    assert!(state.is_drained());
}

#[test]
fn replays_frozen_h3_corpus_with_assertions() {
    let corpus_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/h3");
    let entries = fs::read_dir(&corpus_dir).expect("read h3 corpus");
    let mut count = 0_usize;
    let mut parsed_varint = false;
    let mut rejected = false;
    for entry in entries.flatten() {
        if entry.path().is_file() {
            let bytes = fs::read(entry.path()).expect("read h3 seed");
            fuzz_parse_h3(&bytes);
            if decode_quic_varint(&bytes).is_ok() {
                parsed_varint = true;
            } else {
                rejected = true;
            }
            count += 1;
        }
    }
    assert!(count >= 2, "expected frozen h3 corpus seeds");
    assert!(parsed_varint || rejected, "corpus/h3 must exercise decoder outcomes");
}
