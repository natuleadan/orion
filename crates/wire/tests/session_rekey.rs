//! Integration tests for per-epoch `rekey_after_records` enforcement.
#![cfg(feature = "pq")]

use orion_contracts::MonotonicClockPort;
use orion_pq::fake::CounterEntropy;
use orion_wire::{PqSession, PqSessionConfig, SessionRole, WireError, hybrid};

struct TestClock(u64);

impl MonotonicClockPort for TestClock {
    fn now_ms(&self) -> u64 {
        self.0
    }
}

#[test]
fn rekey_after_records_triggers_rotation_and_resets_after_rotate() {
    let mut client_rng = CounterEntropy::new(11);
    let (hello, state) = hybrid::start(&mut client_rng).expect("hello");
    let mut server_rng = CounterEntropy::new(12);
    let (reply, server_keys) = hybrid::respond(&hello, &mut server_rng).expect("reply");
    let client_keys = hybrid::finish(&state, &hello, &reply).expect("finish");
    let transcript = hybrid::transcript_hash(&hello, &reply);
    let sid = hybrid::session_id(&transcript);

    let clock = TestClock(100);
    let cfg = PqSessionConfig::new().with_rekey_after_records(2);
    let mut client = PqSession::from_handshake_with_config(
        &client_keys,
        SessionRole::Client,
        &clock,
        60_000,
        sid,
        cfg,
    );
    let mut server =
        PqSession::from_handshake(&server_keys, SessionRole::Server, &clock, 60_000, sid);

    let f1 = client.send(b"one", &clock).expect("record 1");
    let f2 = client.send(b"two", &clock).expect("record 2");
    assert_eq!(server.receive(&f1, &clock).expect("rx 1"), b"one");
    assert_eq!(server.receive(&f2, &clock).expect("rx 2"), b"two");

    // Third record in the same epoch must require rotation.
    assert_eq!(client.send(b"three", &clock), Err(WireError::RotationRequired));

    // Rotating both peers resets tx_seq and allows sending in epoch 1.
    client.rotate(&clock, 60_000).expect("client rotate");
    server.rotate(&clock, 60_000).expect("server rotate");
    let f3 = client.send(b"three", &clock).expect("record 1 of epoch 1");
    assert_eq!(server.receive(&f3, &clock).expect("rx 3"), b"three");
}
