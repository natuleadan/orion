//! Outbound reconnect primitives: jitter, breaker pause, heartbeat and resume.

#![cfg(feature = "outbound-sse")]

use orion_contracts::EntropySource;
use orion_client::outbound::SseClient;

struct Fixed(u64);

impl EntropySource for Fixed {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let bytes = self.0.to_le_bytes();
        for (index, byte) in dest.iter_mut().enumerate() {
            *byte = bytes[index % 8];
        }
    }
}

#[test]
fn sse_reconnect_primitives_and_resume_are_wired() {
    let mut client = SseClient::new(4_096, 1_000, 8_000, 4);
    let plain = client.next_reconnect_delay_ms().expect("plain delay");
    client.reset_reconnect();
    let jittered = client
        .next_reconnect_delay_with_jitter_ms(&mut Fixed(200))
        .expect("jittered delay");
    assert_ne!(jittered, plain, "jitter must differ from plain backoff");
    assert!((750..=1_250).contains(&jittered));

    assert!(!client.has_reconnect_heartbeat());
    client.note_heartbeat(10_000);
    assert!(client.has_reconnect_heartbeat());
    assert!(!client.is_reconnect_stale(10_500));
    assert!(client.is_reconnect_stale(41_000));

    client.note_breaker_open();
    assert!(!client.has_reconnect_budget());
    client.reset_reconnect();
    assert!(client.has_reconnect_budget());

    let events = client
        .push_bytes(b"id: 7\ndata: ok\n\n")
        .expect("valid SSE event");
    assert_eq!(events.len(), 1);
    assert_eq!(client.last_event_id(), Some("7"));
}
