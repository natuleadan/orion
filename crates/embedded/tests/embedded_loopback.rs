//! Loopback tests for `#![no_std]` `orion-embedded` (`256B..=4KiB`, CRC-16/CRC-32C, watchdog cancel, stale-drop).

use orion_contracts::test_util::SyntheticClock;
use orion_contracts::{Priority, ProtocolVersion};
use orion_embedded::EmbeddedNode;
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
