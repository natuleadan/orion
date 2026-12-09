//! Core contract primitives: capabilities, patch semantics, failure policies, and response ceilings.

use orion_contracts::{CapabilityManifest, ProtocolVersion, Patch};
use orion_resilience::{TripPhase, CallOutcome, TripGate, FailurePolicy, ResilienceError, decide};
use orion_security::{SsrfPolicy, SecurityError};
use orion_transport_rest::MaxResponseBytes;
use orion_transport_rest::ceiling::ResponseCeiling;

fn manifest(version: ProtocolVersion) -> CapabilityManifest {
    CapabilityManifest { protocol_version: version, min_supported_version: ProtocolVersion::new(1, 0, 0), max_frame_bytes: 4_096, max_concurrent_streams: 8, features: [String::from("delta"), String::from("theme")].into_iter().collect() }
}

#[test]
fn capability_intersection_and_downgrade() {
    let local = manifest(ProtocolVersion::new(1, 4, 0)); let mut peer = manifest(ProtocolVersion::new(1, 3, 0));
    peer.features.insert(String::from("unknown-future")); let negotiated = local.intersect(&peer).expect("intersect");
    assert_eq!(negotiated.protocol_version, ProtocolVersion::new(1, 3, 0), "lower version chosen"); assert_eq!(negotiated.min_supported_version, ProtocolVersion::new(1, 0, 0), "floor preserved");
    assert!(negotiated.features.contains("delta") && !negotiated.features.contains("unknown-future"), "unknown feature dropped");
    peer.protocol_version = ProtocolVersion::new(1, 0, 0); peer.min_supported_version = ProtocolVersion::new(1, 4, 0);
    assert!(local.intersect(&peer).is_err(), "downgrade rejected"); peer.protocol_version = ProtocolVersion::new(2, 0, 0);
    assert!(local.intersect(&peer).is_err(), "major mismatch rejected");
}

#[test]
fn fail_open_and_fail_closed_with_breaker() {
    let mut b = TripGate::new(1, 60_000); b.record_outcome(CallOutcome::ServerFailure, 100, None); assert_eq!(b.state(), TripPhase::Open);
    assert!(decide(b.state(), FailurePolicy::FailOpen).is_ok()); assert_eq!(decide(b.state(), FailurePolicy::FailClosed), Err(ResilienceError::GateLatched)); assert_eq!(b.allow(200, None), Err(ResilienceError::GateLatched));
    assert_eq!(SsrfPolicy::default().validate_url("http://127.0.0.1/"), Err(SecurityError::SsrfBlocked));
}

#[test]
fn patch_distinguishes_absent_null_and_value() {
    let value = Patch::Value(String::from("x")); assert!(Patch::<String>::Absent.is_absent()); assert!(Patch::<String>::Null.is_null()); assert!(value.is_value());
    assert_eq!(value.as_ref(), Patch::Value(&String::from("x"))); assert_eq!(Patch::<u8>::default(), Patch::Absent); assert_eq!(value.map(|v| v.len()), Patch::Value(1));
}

#[test]
fn breaker_uses_a_minimum_threshold_for_low_traffic() {
    let mut b = TripGate::new(3, 1_000);
    b.record_outcome(CallOutcome::ServerFailure, 100, None); b.record_outcome(CallOutcome::ServerFailure, 110, None);
    assert_eq!(b.state(), TripPhase::Closed, "below threshold");
    b.record_outcome(CallOutcome::ServerFailure, 120, None);
    assert_eq!(b.state(), TripPhase::Open); assert_eq!(b.allow(130, None), Err(ResilienceError::GateLatched));
}

#[test] fn max_response_bytes_ceiling_is_exact() {
 assert_eq!(MaxResponseBytes::strict(4).ceiling(), ResponseCeiling::Bytes(4), "strict ceiling"); assert!(!MaxResponseBytes::strict(4).allows(5), "over strict cap rejected");
 assert_eq!(MaxResponseBytes::unlimited().cap(), u64::MAX, "unlimited marker"); assert!(MaxResponseBytes::unlimited().allows(u64::MAX), "unlimited allows max");
}
