//! HTTP/3 and QUIC behavior: alt-svc, zero-RTT, migration, and draining.

use std::net::SocketAddr;
use orion_adapters::H3ProtocolAdapter;
use orion_transport_h3::{AltSvcConfig, EarlyDataDecision, HandshakePhase, QpackGuard, QuicConnectionState, evaluate_zero_rtt, evaluate_zero_rtt_response, fuzz_parse_h3, decode_quic_varint, encode_quic_varint};
use orion_transport_rest::{RestError, check_header_block_limits, require_content_type};
use orion_transport_wss::HandshakePolicy;

#[test] fn h3_adapter_alt_svc_and_quic_stack() {
 let adapter = H3ProtocolAdapter::new(8_443); assert_eq!(adapter.alt_svc_header(), "h3=\":8443\"; ma=86400", "alt-svc advertised");
 assert_eq!(AltSvcConfig { port: 443, max_age_secs: 60 }.header_value(), "h3=\":443\"; ma=60", "alt-svc config formats");
 assert_eq!(orion_transport_h3::quic::default_alpn(), b"h3", "real h3 stack linked"); let cfg = orion_transport_h3::quic::QuicEndpointConfig::default(); assert!(cfg.build_transport_config().is_ok(), "quinn transport config built");
}

#[test] fn zero_rtt_idempotency_and_425_response() {
 assert_eq!(evaluate_zero_rtt("GET", HandshakePhase::EarlyData0Rtt), EarlyDataDecision::Allowed, "GET allowed early");
 assert_eq!(evaluate_zero_rtt("POST", HandshakePhase::EarlyData0Rtt), EarlyDataDecision::RejectTooEarly425, "POST rejected early");
 assert_eq!(evaluate_zero_rtt("POST", HandshakePhase::Completed1Rtt), EarlyDataDecision::Allowed, "1-RTT unrestricted");
 let err = evaluate_zero_rtt_response("POST", HandshakePhase::EarlyData0Rtt).expect_err("too early"); assert_eq!(err.as_ref().status().as_u16(), 425, "425 response emitted");
}

#[test] fn quic_migration_and_goaway_drain() {
 let addr: SocketAddr = "127.0.0.1:4433".parse().expect("addr"); let other: SocketAddr = "127.0.0.1:4434".parse().expect("addr2"); let mut denied = QuicConnectionState::new(addr).with_migration_policy(orion_transport_h3::MigrationPolicy::Deny);
 assert!(denied.try_migrate_peer(other).is_err(), "migration denied"); let mut conn = QuicConnectionState::new(addr); conn.try_migrate_peer(other).expect("migrate");
 assert_eq!(conn.migration_count(), 1, "migration counted"); conn.accept_stream(3).expect("accept"); conn.initiate_goaway(2);
 assert!(conn.accept_stream(4).is_err(), "stream above goaway refused"); conn.finish_stream(); assert!(conn.is_drained(), "drain completed");
 let adapter = H3ProtocolAdapter::new(443); adapter.accept_stream(1).expect("accept"); let frame = adapter.drain_goaway(1, 100, 0).expect("goaway"); assert_eq!(frame[0], 0x07, "h3 GOAWAY frame type");
}

#[test] fn h3_fuzz_and_varint_roundtrip() {
 fuzz_parse_h3(&[0x07, 0x02, 0x01, 0xff, 0x00]); let mut out = Vec::new(); encode_quic_varint(16_383, &mut out).expect("encode");
 assert_eq!(decode_quic_varint(&out).expect("decode"), (16_383, 2), "two-byte varint roundtrip"); assert!(decode_quic_varint(&[]).is_err(), "empty varint rejected");
 assert_eq!(QpackGuard::default().check_size(17 * 1024).expect_err("431").code(), "ORION_H3_QPACK_431", "qpack cap code");
}

#[test] fn status_431_415_and_origin_fail_closed() {
 assert_eq!(check_header_block_limits([("a", "b")], 0, 10).expect_err("431"), RestError::HeadersTooLarge, "header cap is 431");
 assert_eq!(require_content_type(None, "application/json").expect_err("415"), RestError::UnsupportedMediaType, "missing type is 415");
 assert!(HandshakePolicy::default().validate_origin(None).is_err(), "wss origin fail-closed"); assert!(QpackGuard::default().check_size(20_000).is_err(), "h3 qpack 431 guard");
}
