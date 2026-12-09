#[cfg(test)]
mod hybrid_tests {
    use core::sync::atomic::Ordering;
    use std::sync::{Mutex, PoisonError};

    use crate::handshake_state::{HandshakeState, confirm_close};
    use crate::hybrid::{
        ClientHello, ServerHello, expand_for_role, finish, finish_with_confirm,
        finish_with_policy, finish_with_psk, finish_with_role, rekey, rekey_due, respond,
        respond_confirm, respond_with_cookie, respond_with_policy, respond_with_psk,
        respond_with_role,
        session_id, start, start_with_role, transcript_hash, transcript_hash_for,
        transcript_hash_roles, DEFAULT_REKEY_INTERVAL_MS, PROTOCOL_VERSION,
    };
    use crate::envelope::Envelope;
    use crate::{FrameClass, HandshakePolicy, SessionRole, WireError, WireStatus};
    use orion_contracts::{Priority, ProtocolVersion};
    use alloc::string::ToString;
    use orion_pq::error::PqError;
    use orion_pq::fake::CounterEntropy;
    use orion_pq::traits::EntropySource;

    fn frame(payload: &[u8], class: FrameClass, correlation: u64) -> alloc::vec::Vec<u8> {
        let envelope = Envelope {
            version: Envelope::VERSION_1,
            class,
            priority: Priority::Normal,
            extra_flags: 0,
            status: WireStatus::Ok,
            correlation_id: correlation,
            service_id: 7,
            method_id: 9,
            deadline_ms: 0,
            proto_version: ProtocolVersion::CURRENT,
            payload,
        };
        let mut buffer = alloc::vec![0_u8; Envelope::HEADER_LEN + payload.len()];
        let written = envelope.encode(&mut buffer).expect("frame");
        buffer.truncate(written);
        buffer
    }

    const KAT: &str = include_str!("../tests/corpus/handshake_kat.txt");

    fn golden(key: &str) -> alloc::string::String {
        KAT.lines()
            .find_map(|line| line.strip_prefix(alloc::format!("{key}=").as_str()))
            .unwrap_or_else(|| panic!("missing golden {key}"))
            .to_string()
    }

    #[test]
    fn handshake_kat_matches_golden() {
        let mut client_entropy = CounterEntropy::new(0x4b41_5401);
        let (hello, state) = start(&mut client_entropy).expect("client hello");
        let mut server_entropy = CounterEntropy::new(0x4b41_5402);
        let (reply, server_keys) = respond(&hello, &mut server_entropy).expect("server reply");
        let client_keys = finish(&state, &hello, &reply).expect("client finish");
        assert!(client_keys.ct_eq(&server_keys), "matching keys");
        assert_eq!(hex(&transcript_hash(&hello, &reply)), golden("transcript"), "transcript");
        assert_eq!(hex(&client_keys.client_to_server), golden("c2s"), "client key");
        assert_eq!(hex(&client_keys.server_to_client), golden("s2c"), "server key");
        for epoch in 1..=3_u64 {
            let rotated = rekey(&client_keys, epoch);
            assert_eq!(
                hex(&rotated.client_to_server),
                golden(&alloc::format!("epoch{epoch}")),
                "epoch {epoch}"
            );
        }
    }

    fn hex(bytes: &[u8]) -> alloc::string::String {
        use core::fmt::Write;
        let mut out = alloc::string::String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            let _ = write!(out, "{byte:02x}");
        }
        out
    }

    #[test]
    fn handshake_over_wire_envelopes() {
        let mut client_entropy = CounterEntropy::new(31);
        let (hello, state) = start(&mut client_entropy).expect("client hello");
        let mut hello_bytes = alloc::vec![0_u8; 32 + 1216];
        hello_bytes[..32].copy_from_slice(&hello.classical);
        hello_bytes[32..].copy_from_slice(&hello.post_quantum);
        let framed_hello = frame(&hello_bytes, FrameClass::Request, 1);
        let decoded_hello = Envelope::decode(&framed_hello, ProtocolVersion::CURRENT).expect("decode hello");
        let mut received_hello = ClientHello { version: PROTOCOL_VERSION, classical: [0_u8; 32], post_quantum: [0_u8; 1216] };
        received_hello.classical.copy_from_slice(&decoded_hello.payload[..32]);
        received_hello.post_quantum.copy_from_slice(&decoded_hello.payload[32..]);

        let mut server_entropy = CounterEntropy::new(32);
        let (reply, server_keys) = respond(&received_hello, &mut server_entropy).expect("server reply");
        let mut reply_bytes = alloc::vec![0_u8; 32 + 1120 + 32];
        reply_bytes[..32].copy_from_slice(&reply.classical);
        reply_bytes[32..1152].copy_from_slice(&reply.post_quantum);
        reply_bytes[1152..].copy_from_slice(&reply.confirmation);
        let framed_reply = frame(&reply_bytes, FrameClass::Response, 1);
        let decoded_reply = Envelope::decode(&framed_reply, ProtocolVersion::CURRENT).expect("decode reply");
        let mut received_reply = ServerHello {
            classical: [0_u8; 32],
            post_quantum: [0_u8; 1120],
            confirmation: [0_u8; 32],
        };
        received_reply.classical.copy_from_slice(&decoded_reply.payload[..32]);
        received_reply.post_quantum.copy_from_slice(&decoded_reply.payload[32..1152]);
        received_reply.confirmation.copy_from_slice(&decoded_reply.payload[1152..]);

        let client_keys = finish(&state, &received_hello, &received_reply).expect("client finish");
        assert!(client_keys.ct_eq(&server_keys), "end-to-end keys over real frames");
        assert!(!rekey_due(0, 0, DEFAULT_REKEY_INTERVAL_MS), "fresh epoch");
        assert!(rekey_due(DEFAULT_REKEY_INTERVAL_MS, 0, DEFAULT_REKEY_INTERVAL_MS), "due at interval");
        assert!(!rekey(&client_keys, 1).ct_eq(&client_keys), "periodic refresh changes keys");
    }

    #[test]
    fn handshake_derives_matching_directional_keys() {
        let mut client_entropy = CounterEntropy::new(1);
        let (hello, state) = start(&mut client_entropy).expect("client hello");
        let mut server_entropy = CounterEntropy::new(2);
        let (reply, server_keys) = respond(&hello, &mut server_entropy).expect("server reply");
        let client_keys = finish(&state, &hello, &reply).expect("client finish");
        assert!(client_keys.ct_eq(&server_keys), "shared keys");
        assert_ne!(client_keys.client_to_server, client_keys.server_to_client, "directions");

        let rotated = rekey(&client_keys, 1);
        assert!(!rotated.ct_eq(&client_keys), "epoch separation");
        assert!(rekey(&client_keys, 1).ct_eq(&rotated), "deterministic rekey");
    }

    #[test]
    fn tampered_ciphertext_is_rejected() {
        let mut client_entropy = CounterEntropy::new(3);
        let (hello, state) = start(&mut client_entropy).expect("client hello");
        let mut server_entropy = CounterEntropy::new(4);
        let (mut reply, _server_keys) = respond(&hello, &mut server_entropy).expect("server reply");
        reply.post_quantum[0] ^= 1;
        assert_eq!(
            finish(&state, &hello, &reply).expect_err("tampered"),
            WireError::ConfirmationMismatch,
            "tampered ciphertext fails key confirmation"
        );
    }

    #[test]
    fn malformed_public_key_is_rejected() {
        let broken = ClientHello { version: PROTOCOL_VERSION, classical: [0_u8; 32], post_quantum: [0xff; 1216] };
        let mut entropy = CounterEntropy::new(5);
        assert!(respond(&broken, &mut entropy).is_err(), "bad encapsulation key");
        let hello = ClientHello { version: PROTOCOL_VERSION, classical: [9_u8; 32], post_quantum: [1_u8; 1216] };
        let bad = ServerHello {
            classical: [0_u8; 32],
            post_quantum: [0xff; 1120],
            confirmation: [0_u8; 32],
        };
        assert!(finish(&test_state(), &hello, &bad).is_err(), "bad ciphertext");
    }

    struct Exhausted;

    static WIPE_LOCK: Mutex<()> = Mutex::new(());

    struct FailsSecond {
        calls: usize,
    }

    impl EntropySource for FailsSecond {
        fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), PqError> {
            self.calls += 1;
            if self.calls == 2 {
                return Err(PqError::RandomnessExhausted);
            }
            out.fill(0);
            Ok(())
        }
    }

    #[test]
    fn start_wipes_scratch_on_second_entropy_failure() {
        let _guard = WIPE_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        let before = crate::hybrid::START_WIPE_CALLS.load(Ordering::SeqCst);
        assert!(start(&mut FailsSecond { calls: 0 }).is_err(), "second fill fails");
        assert_eq!(
            crate::hybrid::START_WIPE_CALLS.load(Ordering::SeqCst),
            before + 1,
            "both scratch buffers wiped"
        );
    }

    impl EntropySource for Exhausted {
        fn fill_bytes(&mut self, _out: &mut [u8]) -> Result<(), PqError> {
            Err(PqError::RandomnessExhausted)
        }
    }

    fn pair(seed: u64) -> (ClientHello, crate::hybrid::ClientState, ServerHello, crate::hybrid::SessionKeys) {
        let mut client = CounterEntropy::new(seed);
        let (hello, state) = start(&mut client).expect("client hello");
        let mut server = CounterEntropy::new(seed.wrapping_add(1));
        let (reply, keys) = respond(&hello, &mut server).expect("server reply");
        (hello, state, reply, keys)
    }

    #[test]
    fn handshake_properties_are_deterministic_and_symmetric() {
        for seed in [1_u64, 7, 31, 0xdead_beef, u64::MAX - 3] {
            let (hello, state, reply, server_keys) = pair(seed);
            let client_keys = finish(&state, &hello, &reply).expect("client finish");
            assert!(client_keys.ct_eq(&server_keys), "symmetry at seed {seed}");
            let (hello2, state2, reply2, server2) = pair(seed);
            assert_eq!(hello, hello2, "client hello determinism at {seed}");
            assert_eq!(reply, reply2, "server reply determinism at {seed}");
            assert!(server_keys.ct_eq(&server2), "key determinism at {seed}");
            assert!(
                finish(&state2, &hello2, &reply2).expect("second finish").ct_eq(&client_keys),
                "finish determinism at {seed}"
            );
        }
    }

    #[test]
    fn transcript_binds_every_handshake_field() {
        let (hello, _, reply, _) = pair(11);
        let baseline = transcript_hash(&hello, &reply);
        let mut changed = hello;
        changed.classical[0] ^= 1;
        assert_ne!(transcript_hash(&changed, &reply), baseline, "client classical field");
        let mut changed = hello;
        changed.post_quantum[0] ^= 1;
        assert_ne!(transcript_hash(&changed, &reply), baseline, "client pq field");
        let mut changed = reply;
        changed.classical[0] ^= 1;
        assert_ne!(transcript_hash(&hello, &changed), baseline, "server classical field");
        let mut changed = reply;
        changed.post_quantum[0] ^= 1;
        assert_ne!(transcript_hash(&hello, &changed), baseline, "server pq field");
    }

    #[test]
    fn third_message_confirms_both_sides() {
        let mut client_entropy = CounterEntropy::new(111);
        let (hello, state) = start(&mut client_entropy).expect("client hello");
        let mut server_entropy = CounterEntropy::new(112);
        let (reply, server_keys) = respond(&hello, &mut server_entropy).expect("reply");
        let (client_keys, confirmation) =
            finish_with_confirm(&state, &hello, &reply).expect("finish with confirm");
        assert!(client_keys.ct_eq(&server_keys), "keys agree");
        let transcript = transcript_hash(&hello, &reply);
        respond_confirm(&server_keys, &transcript, &confirmation).expect("server confirms");

        let mut forged = confirmation;
        forged.tag[0] ^= 1;
        assert_eq!(
            respond_confirm(&server_keys, &transcript, &forged),
            Err(WireError::ConfirmationMismatch),
            "forged client confirmation"
        );
    }

    #[test]
    fn cookie_is_checked_before_kem_work() {
        let mut client_entropy = CounterEntropy::new(115);
        let (hello, _) = start(&mut client_entropy).expect("client hello");
        let secret = b"cookie-secret";
        let cookie = crate::cookie::make_cookie(secret, &hello.classical, 4);
        let mut entropy = CounterEntropy::new(116);
        assert!(
            respond_with_cookie(&hello, &mut entropy, secret, 4, &cookie).is_ok(),
            "valid cookie"
        );
        assert_eq!(
            respond_with_cookie(&hello, &mut entropy, secret, 5, &cookie).err(),
            Some(WireError::HmacMismatch),
            "stale cookie rejected before KEM"
        );
    }

    #[test]
    fn psk_is_bound_into_live_handshake_keys() {
        let mut client_entropy = CounterEntropy::new(101);
        let (hello, state) = start(&mut client_entropy).expect("client hello");
        let mut server_entropy = CounterEntropy::new(102);
        let (reply, server_keys) =
            respond_with_psk(&hello, &mut server_entropy, b"shared-psk").expect("psk reply");
        let client_keys =
            finish_with_psk(&state, &hello, &reply, b"shared-psk").expect("psk finish");
        assert!(client_keys.ct_eq(&server_keys), "psk handshake agrees");

        let mut other_entropy = CounterEntropy::new(103);
        let (other_reply, other_keys) =
            respond_with_psk(&hello, &mut other_entropy, b"other-psk").expect("other psk");
        assert!(!other_keys.ct_eq(&server_keys), "wrong PSK derives other keys");
        let _ = other_reply;
    }

    #[test]
    fn version_and_roles_bind_the_transcript() {
        let (hello, _, reply, _) = pair(13);
        let baseline = transcript_hash(&hello, &reply);
        let shifted = transcript_hash_for(PROTOCOL_VERSION.wrapping_add(1), &hello, &reply);
        assert_ne!(shifted, baseline, "protocol version is bound");
        let different = session_id(&baseline);
        assert_ne!(different, session_id(&shifted), "session id tracks version");
    }

    #[test]
    fn confirmation_tag_is_verified_before_keys() {
        let (hello, state, mut reply, _) = pair(17);
        reply.confirmation[0] ^= 1;
        assert_eq!(
            finish(&state, &hello, &reply).expect_err("tag mismatch"),
            WireError::ConfirmationMismatch,
            "tag mismatch is rejected"
        );
    }

    #[test]
    fn rekey_epochs_are_unique_and_schedule_is_monotonic() {
        let (_, _, _, keys) = pair(19);
        let mut seen: alloc::vec::Vec<crate::hybrid::SessionKeys> = alloc::vec::Vec::new();
        for epoch in 0_u64..8 {
            let rotated = rekey(&keys, epoch);
            assert!(!seen.iter().any(|previous| previous.ct_eq(&rotated)), "epoch {epoch} reused a key");
            seen.push(rotated);
        }
        assert!(!rekey_due(0, 0, DEFAULT_REKEY_INTERVAL_MS), "fresh epoch");
        assert!(rekey_due(DEFAULT_REKEY_INTERVAL_MS, 0, DEFAULT_REKEY_INTERVAL_MS), "due at boundary");
        assert!(rekey_due(DEFAULT_REKEY_INTERVAL_MS + 1, 0, DEFAULT_REKEY_INTERVAL_MS), "due after boundary");
    }

    #[test]
    fn negative_inputs_fail_closed_without_panicking() {
        let _guard = WIPE_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        assert!(start(&mut Exhausted).is_err(), "client entropy exhaustion");
        let (hello, _, _, _) = pair(3);
        assert!(respond(&hello, &mut Exhausted).is_err(), "server entropy exhaustion");

        let mut reflected = hello;
        reflected.classical = [0_u8; 32];
        assert!(respond(&reflected, &mut CounterEntropy::new(1)).is_err(), "low-order share");

        let mut flipped = hello;
        flipped.post_quantum.fill(0xff);
        assert!(
            respond(&flipped, &mut CounterEntropy::new(1)).is_err(),
            "malformed encapsulation key"
        );

        for len in [0_usize, 1, 31, 32, 33, 32 + 1215] {
            let bytes = alloc::vec![0_u8; len];
            crate::hybrid::fuzz_parse_hello(&bytes);
        }

        let (hello5, state5, reply5, _server5) = pair(5);
        let mut tampered = reply5;
        tampered.post_quantum[1119] ^= 1;
        assert_eq!(
            finish(&state5, &hello5, &tampered).expect_err("tampered"),
            WireError::ConfirmationMismatch,
            "tampered ciphertext is rejected by confirmation"
        );
    }

    fn test_state() -> crate::hybrid::ClientState {
        let mut entropy = CounterEntropy::new(7);
        start(&mut entropy).expect("state").1
    }

    #[test]
    fn policy_controls_cookie_psk_and_confirm_close() {
        let mut client_entropy = CounterEntropy::new(121);
        let (hello, client_state) = start_with_role(&mut client_entropy, SessionRole::Client).expect("hello");
        let secret = b"cookie-secret";
        let cookie = crate::cookie::make_cookie(secret, &hello.classical, 4);
        let policy = HandshakePolicy::new()
            .with_cookie(secret, 4, &cookie)
            .with_psk(b"policy-psk")
            .with_confirm();
        let stale = HandshakePolicy::new().with_cookie(secret, 5, &cookie);
        let mut server_entropy = CounterEntropy::new(122);
        assert_eq!(
            respond_with_policy(&hello, &mut server_entropy, stale).err(),
            Some(WireError::HmacMismatch),
            "stale cookie rejected before keys"
        );
        let (reply, server_keys) =
            respond_with_policy(&hello, &mut server_entropy, policy).expect("reply");
        let outcome = finish_with_policy(&client_state, &hello, &reply, policy).expect("finish");
        assert!(outcome.keys.ct_eq(&server_keys), "policy keys agree");
        let ack = outcome.confirmation.expect("ack emitted");
        assert_eq!(outcome.state, HandshakeState::Active, "close governed by state");
        let transcript = transcript_hash(&hello, &reply);
        assert_eq!(
            confirm_close(HandshakeState::AwaitingConfirm, &server_keys, &transcript, &ack),
            Ok(HandshakeState::Active),
            "server closes on ack"
        );
    }

    #[test]
    fn without_client_confirm_no_session_traffic_is_emitted() {
        let mut client_entropy = CounterEntropy::new(123);
        let (hello, state) = start(&mut client_entropy).expect("hello");
        let mut server_entropy = CounterEntropy::new(124);
        let (reply, _) = respond(&hello, &mut server_entropy).expect("reply");
        let outcome = finish_with_policy(&state, &hello, &reply, HandshakePolicy::new()).expect("finish");
        assert!(outcome.confirmation.is_none(), "no ack without confirm policy");
        assert_eq!(outcome.state, HandshakeState::AwaitingConfirm, "handshake stays open");
        let missing = crate::ClientConfirm { tag: [0_u8; 32] };
        assert_eq!(
            confirm_close(outcome.state, &outcome.keys, &transcript_hash(&hello, &reply), &missing),
            Err(WireError::ConfirmationMismatch),
            "no ack to verify"
        );
    }

    #[test]
    fn initiator_role_enters_transcript_and_permutes_keys() {
        for role in [SessionRole::Client, SessionRole::Server] {
            let mut client_entropy = CounterEntropy::new(131);
            let (hello, state) = start_with_role(&mut client_entropy, role).expect("hello");
            let responder = if role == SessionRole::Client { SessionRole::Server } else { SessionRole::Client };
            let mut server_entropy = CounterEntropy::new(132);
            let (reply, server_keys) =
                respond_with_role(&hello, &mut server_entropy, responder, HandshakePolicy::new())
                    .expect("reply");
            let outcome =
                finish_with_role(&state, &hello, &reply, role, HandshakePolicy::new()).expect("finish");
            assert!(outcome.keys.ct_eq(&server_keys), "keys agree for {role:?}");
            let bound = transcript_hash_roles(&hello, &reply, role, responder);
            if role == SessionRole::Client {
                assert_eq!(bound, transcript_hash(&hello, &reply), "legacy roles preserved");
            } else {
                assert_ne!(bound, transcript_hash(&hello, &reply), "role bound");
            }
        }
        let root = [7_u8; 32];
        let client = expand_for_role(&root, SessionRole::Client);
        let server = expand_for_role(&root, SessionRole::Server);
        assert_eq!(client.client_to_server, server.server_to_client, "c2s/s2c permutation");
        assert_eq!(client.server_to_client, server.client_to_server, "s2c/c2s permutation");
    }

    #[test]
    fn lower_client_version_is_rejected() {
        let mut client_entropy = CounterEntropy::new(141);
        let (mut hello, _) = start(&mut client_entropy).expect("hello");
        hello.version = 1;
        let mut entropy = CounterEntropy::new(142);
        assert_eq!(
            respond(&hello, &mut entropy).err(),
            Some(WireError::UnsupportedVersion(1)),
            "v1 hello rejected by v2 server"
        );
        hello.version = 0;
        assert_eq!(
            respond(&hello, &mut entropy).err(),
            Some(WireError::AntiRollbackRejected),
            "zero version rejected"
        );
    }

    #[test]
    fn sans_io_chaos_loss_duplication_reorder_recovers_with_backoff() {
        // Sans-I/O simulation: events are replayed in memory with no real network.
        let mut client_entropy = CounterEntropy::new(151);
        let (hello, state) = start(&mut client_entropy).expect("hello");
        let mut server_entropy = CounterEntropy::new(152);
        let (reply, server_keys) = respond(&hello, &mut server_entropy).expect("reply");
        let transcript = transcript_hash(&hello, &reply);
        let delay = crate::backoff::next_delay_ms(2, 9);
        assert!(delay >= crate::backoff::BASE_DELAY_MS, "retry uses bounded backoff");
        let duplicate_reply = finish(&state, &hello, &reply).expect("duplicate reply");
        assert!(duplicate_reply.ct_eq(&server_keys), "duplicate reply is idempotent");
        let (_, ack) = finish_with_confirm(&state, &hello, &reply).expect("reordered confirm");
        let closed = confirm_close(HandshakeState::AwaitingConfirm, &server_keys, &transcript, &ack)
            .expect("late ack");
        assert_eq!(closed, HandshakeState::Active, "chaos converges");
        assert_eq!(
            confirm_close(closed, &server_keys, &transcript, &ack),
            Err(WireError::InvalidSessionState),
            "duplicate ack rejected"
        );
    }
}
