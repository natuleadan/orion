//! Loopback tests for `#![no_std]` `orion-embedded` (`256B..=4KiB`, CRC-16/CRC-32C, watchdog cancel, stale-drop).

use orion_contracts::test_util::SyntheticClock;
use orion_contracts::{Priority, ProtocolVersion};
use orion_embedded::{EmbeddedNode, EmbeddedSession, WatchdogError, WatchdogTimer};
use orion_wire::{Envelope, FrameClass, WireError, WireStatus};

#[test]
fn embedded_tx_rx_drip_watchdog_cancel_and_replay_protection() {
    let mut node_tx = EmbeddedNode::<256>::new(ProtocolVersion::CURRENT, 5_000, 100);
    let mut node_rx = EmbeddedNode::<256>::new(ProtocolVersion::CURRENT, 5_000, 100);

    let req = Envelope {
        version: Envelope::VERSION_1,
        class: FrameClass::Request,
        priority: Priority::Normal,
        extra_flags: 0,
        status: WireStatus::Ok,
        correlation_id: 7,
        service_id: 10,
        method_id: 20,
        deadline_ms: 250,
        proto_version: ProtocolVersion::CURRENT,
        payload: b"sensor:42",
    };

    let mut wire_buf = [0_u8; 256];
    let n = node_tx.tx_frame(&req, &mut wire_buf).expect("tx");

 // 1-byte drip RX
    let mut decoded_payload = Vec::new();
    for &b in &wire_buf[..n] {
        if let Some((env, _)) = node_rx.rx_feed(&[b], 200).expect("rx") {
            decoded_payload.extend_from_slice(env.payload);
        }
    }
    assert_eq!(decoded_payload, b"sensor:42");

 // Replay of correlation_id 7 must be rejected
    assert_eq!(
        node_rx.rx_feed(&wire_buf[..n], 300),
        Err(WireError::ReplayDetected)
    );

 // Watchdog expiration triggers fail-closed Cancel frame with Priority:Emergency.
    let clock = SyntheticClock::new(5_200);
    assert!(node_rx.is_watchdog_expired(5_200));
    let mut cancel_wire = [0_u8; 256];
    let cancel_len = node_rx
        .poll_watchdog_cancel(&clock, 7, &mut cancel_wire)
        .expect("poll")
        .expect("cancel emitted");
    let mut verifier = EmbeddedNode::<256>::new(ProtocolVersion::CURRENT, 5_000, 100);
    let (cancel_env, _) = verifier
        .rx_feed(&cancel_wire[..cancel_len], 5_200)
        .expect("decode cancel")
        .expect("frame");
    assert_eq!(cancel_env.class, FrameClass::Cancel);
    assert_eq!(cancel_env.priority, Priority::Emergency);
}

#[test]
fn embedded_sensor_crc16_profile_corruption_and_clock_stale_drop() {
    let mut sensor_tx = EmbeddedNode::<256>::new_sensor_crc16(ProtocolVersion::CURRENT, 5_000, 0);
    let mut sensor_rx = EmbeddedNode::<256>::new_sensor_crc16(ProtocolVersion::CURRENT, 5_000, 0);

    let telemetry = Envelope {
        version: Envelope::VERSION_1,
        class: FrameClass::Request,
        priority: Priority::Normal,
        extra_flags: 0,
        status: WireStatus::Ok,
        correlation_id: 11,
        service_id: 2,
        method_id: 3,
        deadline_ms: 100,
        proto_version: ProtocolVersion::CURRENT,
        payload: b"temp:23",
    };
    let mut buf = [0_u8; 256];
    let n = sensor_tx.tx_frame(&telemetry, &mut buf).expect("tx crc16");

    let mut corrupt = buf;
    corrupt[n / 2] ^= 0x01;
    assert_eq!(
        sensor_rx.rx_feed(&corrupt[..n], 50),
        Err(WireError::CrcMismatch)
    );

    let stale_clock = SyntheticClock::new(200);
    assert_eq!(
        sensor_rx.rx_feed_with_clock(&buf[..n], &stale_clock, 50),
        Err(WireError::ReplayDetected)
    );
}

#[test]
fn watchdog_zero_timeout_monotonic_feed_and_embedded_session() {
    assert_eq!(WatchdogTimer::try_new(0, 0), Err(WatchdogError::ZeroTimeout));
    assert!(!WatchdogTimer::new(0, 0).is_expired(0));
    let mut timer = WatchdogTimer::new(60, 0);
    assert!(!timer.is_expired(0));
    timer.feed(100);
    timer.feed(50);
    assert!(!timer.poll(150));
    assert!(timer.poll(161));

    let mut session = EmbeddedSession::bind(9, 100);
    session.touch(50);
    assert_eq!(session.subject_id(), 9);
    assert_eq!(session.age_ms(200), 100);
    session.touch(250);
    assert_eq!(session.age_ms(200), 0);
}

#[test]
fn watchdog_zero_correlation_is_ignored_and_local_cancel_echo_is_rejected() {
    let clock = SyntheticClock::new(5_200);
    let mut node = EmbeddedNode::<256>::new(ProtocolVersion::CURRENT, 5_000, 0);
    let mut tx = [0_u8; 256];
    assert_eq!(node.poll_watchdog_cancel(&clock, 0, &mut tx), Ok(None));

    let mut tx = [0_u8; 256];
    let written = node
        .poll_watchdog_cancel(&clock, 99, &mut tx)
        .expect("poll")
        .expect("cancel");
    assert_eq!(
        node.rx_feed(&tx[..written], 5_200),
        Err(WireError::ReplayDetected)
    );
}

#[test]
fn high_minimum_protocol_and_4k_profile_are_observable() {
    let clock = SyntheticClock::new(5_200);
    let mut node = EmbeddedNode::<256>::new(ProtocolVersion::new(2, 0, 0), 5_000, 0);
    let mut tx = [0_u8; 256];
    let written = node
        .poll_watchdog_cancel(&clock, 21, &mut tx)
        .expect("poll")
        .expect("cancel");
    let verifier = EmbeddedNode::<256>::new(ProtocolVersion::CURRENT, 5_000, 0);
    let mut verifier = verifier;
    let (cancel, _) = verifier
        .rx_feed(&tx[..written], 5_200)
        .expect("own cancel decoded")
        .expect("frame");
    assert_eq!(cancel.class, FrameClass::Cancel);
    let mut own = EmbeddedNode::<256>::new(ProtocolVersion::new(2, 0, 0), 5_000, 0);
    assert!(own.rx_feed(&tx[..written], 5_200).is_ok());

    let low = Envelope {
        version: Envelope::VERSION_1,
        class: FrameClass::Request,
        priority: Priority::Normal,
        extra_flags: 0,
        status: WireStatus::Ok,
        correlation_id: 22,
        service_id: 1,
        method_id: 2,
        deadline_ms: 0,
        proto_version: ProtocolVersion::new(0, 9, 0),
        payload: b"low",
    };
    let mut low_tx = [0_u8; 256];
    let low_len = EmbeddedNode::<256>::new(ProtocolVersion::new(0, 9, 0), 5_000, 0)
        .tx_frame(&low, &mut low_tx)
        .expect("low tx");
    let mut strict = EmbeddedNode::<256>::new(ProtocolVersion::CURRENT, 5_000, 0);
    assert_eq!(
        strict.rx_feed(&low_tx[..low_len], 10),
        Err(WireError::AntiRollbackRejected)
    );

    let mut big = EmbeddedNode::<4096>::new(ProtocolVersion::CURRENT, 5_000, 0);
    let big_env = Envelope {
        version: Envelope::VERSION_1,
        class: FrameClass::Request,
        priority: Priority::Bulk,
        extra_flags: 0,
        status: WireStatus::Ok,
        correlation_id: 33,
        service_id: 1,
        method_id: 2,
        deadline_ms: 0,
        proto_version: ProtocolVersion::CURRENT,
        payload: &[0x5a_u8; 3_000],
    };
    let mut big_wire = [0_u8; 4096];
    let big_len = big.tx_frame(&big_env, &mut big_wire).expect("4k tx");
    let (decoded, _) = big.rx_feed(&big_wire[..big_len], 10).expect("4k rx").expect("frame");
    assert_eq!(decoded.payload.len(), 3_000);
}

#[test]
fn stale_frame_with_fresh_id_does_not_kick_watchdog() {
    let clock = SyntheticClock::new(200);
    let mut node = EmbeddedNode::<256>::new(ProtocolVersion::CURRENT, 50, 0);
    let stale = Envelope {
        version: Envelope::VERSION_1,
        class: FrameClass::Request,
        priority: Priority::Normal,
        extra_flags: 0,
        status: WireStatus::Ok,
        correlation_id: 99,
        service_id: 1,
        method_id: 2,
        deadline_ms: 100,
        proto_version: ProtocolVersion::CURRENT,
        payload: b"stale",
    };
    let mut wire = [0_u8; 256];
    let n = node.tx_frame(&stale, &mut wire).expect("tx");
    assert_eq!(
        node.rx_feed_with_clock(&wire[..n], &clock, 50),
        Err(WireError::ReplayDetected)
    );
    #[cfg(feature = "alloc")]
    assert_eq!(node.stale_queue_len(), 0, "stale frame must be evicted");
    assert!(node.is_watchdog_expired(200));
}

#[test]
fn bounded_queue_does_not_reject_ordinary_frames_without_deadline() {
    let clock = SyntheticClock::new(10);
    let mut node = EmbeddedNode::<256>::new(ProtocolVersion::CURRENT, 50, 0);
    for id in 1..=10_u64 {
        let env = Envelope {
            version: Envelope::VERSION_1,
            class: FrameClass::Request,
            priority: Priority::Normal,
            extra_flags: 0,
            status: WireStatus::Ok,
            correlation_id: id,
            service_id: 1,
            method_id: 2,
            deadline_ms: 0,
            proto_version: ProtocolVersion::CURRENT,
            payload: b"ok",
        };
        let mut wire = [0_u8; 256];
        let n = node.tx_frame(&env, &mut wire).expect("tx");
        assert!(node.rx_feed_with_clock(&wire[..n], &clock, 10).is_ok());
    }
    #[cfg(feature = "alloc")]
    assert_eq!(node.stale_queue_len(), 0, "no-deadline frames must not be queued");
}

#[test]
fn bounded_queue_consumes_deadline_frames_after_admission() {
    let clock = SyntheticClock::new(10);
    let mut node = EmbeddedNode::<256>::new(ProtocolVersion::CURRENT, 50, 0);
    for id in 1..=10_u64 {
        let env = Envelope {
            version: Envelope::VERSION_1,
            class: FrameClass::Request,
            priority: Priority::Normal,
            extra_flags: 0,
            status: WireStatus::Ok,
            correlation_id: id,
            service_id: 1,
            method_id: 2,
            deadline_ms: 1_000,
            proto_version: ProtocolVersion::CURRENT,
            payload: b"ok",
        };
        let mut wire = [0_u8; 256];
        let n = node.tx_frame(&env, &mut wire).expect("tx");
        assert!(node.rx_feed_with_clock(&wire[..n], &clock, 10).is_ok());
    }
    #[cfg(feature = "alloc")]
    assert_eq!(node.stale_queue_len(), 0, "admitted frames must be consumed");
}
