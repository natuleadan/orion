//! Embedded probes and watchdog timers governing fail-closed cancellation.

use orion_contracts::test_util::{SyntheticClock, Xoshiro256StarStar};
use orion_contracts::{Priority, ProtocolVersion};
use orion_embedded::{EmbeddedNode, WatchdogTimer};
use orion_facade::mux::{ProbeConfig, ProbeKind, ProbeScope, ProbeState, ProtocolMux};
use orion_wire::{Envelope, FrameClass, WireStatus};

#[test]
fn probe_config_and_watchdog_timeout() {
    let config = ProbeConfig::new().with(ProbeKind::Live, Some("/_alive")).with(ProbeKind::Ready, None).with(ProbeKind::Health, Some("/_healthz"));
    let probe = |path: &str, ready: ProbeState, scope: ProbeScope| ProtocolMux::handle_admin_probe_configured(path, ready, scope, &config);
    assert_eq!(probe("/_alive", ProbeState::Ready, ProbeScope::Public), Some((200, "ok")), "renamed liveness");
    assert_eq!(probe("/_ready", ProbeState::Ready, ProbeScope::Public), None, "disabled readiness");
    assert_eq!(probe("/_healthz", ProbeState::Draining, ProbeScope::Public), Some((503, "draining")), "readiness independent of liveness");
    let mut watchdog = WatchdogTimer::new(50, 1_000); assert!(!watchdog.is_expired(1_049), "before timeout");
    watchdog.feed(1_049); assert!(watchdog.is_expired(1_099), "timeout after kick");
}

#[test]
fn watchdog_expiry_emits_fail_closed_cancel() {
    let clock = SyntheticClock::new(1_000); let mut node = EmbeddedNode::<256>::new(ProtocolVersion::CURRENT, 50, 1_000); let mut tx = [0_u8; 128];
    assert!(node.poll_watchdog_cancel(&clock, 7, &mut tx).expect("fresh poll").is_none(), "no cancel while fresh");
    clock.set_ms(1_060); let written = node.poll_watchdog_cancel(&clock, 7, &mut tx).expect("expired poll").expect("cancel frame");
    let mut receiver = EmbeddedNode::<256>::new(ProtocolVersion::CURRENT, 50, 1_000);
    let (cancel, _) = receiver.rx_feed(&tx[..written], 1_060).expect("decode cancel").expect("frame ready");
    assert_eq!((cancel.class, cancel.priority, cancel.status), (FrameClass::Cancel, Priority::Emergency, WireStatus::Cancelled), "fail-closed cancel");
    assert!(!node.is_watchdog_expired(1_060), "watchdog kicked after emit");
}

#[test]
fn watchdog_timer_contract() {
    assert!(WatchdogTimer::try_new(0, 0).is_err(), "zero timeout rejected"); let mut timer = WatchdogTimer::try_new(50, 1_000).expect("valid timeout");
    assert!(!timer.poll(1_049), "fresh before deadline"); timer.kick(1_049); assert!(timer.is_expired(1_099), "expired at deadline after kick");
    timer.feed(1_200); assert!(!timer.poll(1_249), "feed resets deadline");
}

#[test]
fn deterministic_simulated_request_sampling() {
    let mut payload = [0_u8; 12];
    payload[0] = 0xa5; payload[1] = 2;
    payload[2..10].copy_from_slice(&0x1234_5678_9abc_def0_u64.to_le_bytes()); payload[10..12].copy_from_slice(&3_u16.to_le_bytes());
    let env = Envelope { version: Envelope::VERSION_1, class: FrameClass::Request, priority: Priority::Normal, extra_flags: 0, status: WireStatus::Ok, correlation_id: 42, service_id: 0, method_id: u32::from(payload[1]), deadline_ms: 0, proto_version: ProtocolVersion::CURRENT, payload: &payload };
    let mut wire = [0_u8; 64]; let used = env.encode(&mut wire).expect("envelope");
    assert_eq!(Envelope::decode(&wire[..used], ProtocolVersion::CURRENT).expect("decode").payload.len(), 12);
    let mut a = Xoshiro256StarStar::from_seed(0xdead_beef_cafe_1234); let mut b = Xoshiro256StarStar::from_seed(0xdead_beef_cafe_1234);
    assert_eq!([a.next_u64(), a.next_u64(), a.next_u64()], [b.next_u64(), b.next_u64(), b.next_u64()], "equal entropy yields equal samples"); }
