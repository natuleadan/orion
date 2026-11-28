//! Loopback tests for `#![no_std]` `orion-embedded` (`256B..=4KiB`, watchdog, cancel, replay).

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

    // Watchdog expiration and Cancel frame construction
    assert!(!node_rx.is_watchdog_expired(5_100));
    assert!(node_rx.is_watchdog_expired(5_200));
    let cancel = EmbeddedNode::<256>::cancel_envelope(7);
    assert_eq!(cancel.class, FrameClass::Cancel);
    assert_eq!(cancel.priority, Priority::Emergency);
}
