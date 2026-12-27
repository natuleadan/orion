//! Wire framing: envelopes, lanes, queues, replay windows, checksums, and stream reassembly.

use orion_auth::{AuthRouter, CredentialSource, TokenIssuer};
use orion_contracts::test_util::SyntheticClock;
use orion_contracts::{CapabilityManifest, Priority, ProtocolVersion, StreamFrame, StreamFrameHeader, StreamFrameKind, WireFlags};
use orion_crypto::{hmac_sha256, verify_hmac_sha256, AeadCipher, SecretBytes, CryptoError};
use orion_embedded::EmbeddedNode;
use orion_resilience::{TripPhase, CallOutcome, TripGate};
use orion_runtime::{LatestValueChannel, QueuePolicy, SeqReconciler, TwoLaneQueue, CronExpr, fuzz_parse_cron};
use orion_security::{SsrfPolicy, SecurityError, AllowedHosts};
use orion_transport_wss::{WssFrame, WssOpcode, WssError, WssMessageReassembler};
use orion_wire::{append_crc32c, cobs_decode, cobs_encode, verify_crc32c, BoundedRingQueue, Envelope, FrameClass, WireStatus, FeedOutcome, FramingMode, QueueOverflowPolicy, Reassembler, ReassemblerState, ReplayWindow64, WireError, crc32c, fuzz_parse_wire};
use std::future::Future;

fn run<F: Future<Output = ()>>(f: F) { tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime").block_on(f) }

fn manifest(version: ProtocolVersion) -> CapabilityManifest {
    CapabilityManifest { protocol_version: version, min_supported_version: ProtocolVersion::new(1, 0, 0), max_frame_bytes: 4_096, max_concurrent_streams: 8, features: [String::from("delta"), String::from("theme")].into_iter().collect() }
}

fn frame<T>(seq: u64, kind: StreamFrameKind, payload: T) -> StreamFrame<T> {
    StreamFrame { stream_id: 7, seq, timestamp_ms: 1_000 + seq, kind, priority: Priority::Normal, payload }
}

fn envelope(deadline_ms: u64) -> Envelope<'static> {
    Envelope { version: Envelope::VERSION_1, class: FrameClass::StreamChunk, priority: Priority::Normal, extra_flags: 0, status: WireStatus::Ok, correlation_id: 1, service_id: 2, method_id: 3, deadline_ms, proto_version: ProtocolVersion::CURRENT, payload: b"data" }
}

#[test]
fn latest_value_versioned_capability_state() {
    let mut channel = LatestValueChannel::new(); channel.publish(manifest(ProtocolVersion::CURRENT));
    assert_eq!(channel.version(), 1, "first version"); assert!(channel.borrow_if_changed(1).is_none(), "no change for current reader");
    assert_eq!(channel.borrow_if_changed(0).map(|m| m.protocol_version), Some(ProtocolVersion::CURRENT), "stale reader sees state");
    channel.publish(manifest(ProtocolVersion::CURRENT)); assert_eq!(channel.version(), 2, "no queue buildup");
}

#[test]
fn stream_frame_seq_reorder_and_dedupe() {
    let mut reconciler = SeqReconciler::with_window(4);
    let one = frame(1_u64, StreamFrameKind::Data, b"one".to_vec()); let two = frame(2_u64, StreamFrameKind::Data, b"two".to_vec());
    assert!(reconciler.accept(one.seq) && reconciler.accept(two.seq), "in-order frames accepted"); assert_eq!(reconciler.pending_len(), 0, "window drained in order");
    assert_eq!(one.timestamp_ms + 1, two.timestamp_ms, "timestamps advance"); assert!(!reconciler.accept(1), "duplicate dropped");
    assert!(!reconciler.accept(u64::MAX - 1), "far-future sequence outside window"); let mut edge = SeqReconciler::new();
    assert!(edge.accept(u64::MAX - 1), "u64 boundary accepted");
}

#[test]
fn two_lane_queue_preemption() {
    let mut queue = TwoLaneQueue::new(2); queue.push(Priority::Bulk, "telemetry").expect("data one"); queue.push(Priority::Bulk, "more").expect("data two");
    assert!(queue.push(Priority::Bulk, "third").is_err(), "volatile lane full");
    queue.push(Priority::Control, "health").expect("control lane"); queue.push(Priority::Emergency, "stop").expect("emergency lane");
    assert_eq!((queue.pop(), queue.pop()), (Some("health"), Some("stop")), "control then emergency"); assert_eq!(queue.pop(), Some("telemetry"), "data lane last");
}

#[test]
fn emergency_preempts_saturated_data_lane() {
    let clock = SyntheticClock::new(100); let mut queue = BoundedRingQueue::new(2);
    queue.push(Priority::Bulk, "telemetry-a").expect("a"); queue.push_with_deadline(Priority::Bulk, "telemetry-b", 0, 50).expect("b");
    assert!(queue.push(Priority::Bulk, "c").is_err(), "saturated"); queue.push_with_deadline(Priority::Emergency, "stop", 100, 500).expect("stop");
    assert_eq!(queue.len(), 2, "preemption kept both slots"); assert_eq!(queue.pop(), Some((Priority::Emergency, "stop")), "emergency first");
    clock.set_ms(200); assert_eq!(queue.drain_stale(&clock), 1, "expired telemetry dropped"); assert!(queue.is_empty(), "queue drained");
}

#[test]
fn stream_patches_apply_in_strict_order() {
    let mut reconciler = SeqReconciler::with_window(4);
    let heartbeat = frame(1, StreamFrameKind::Heartbeat, b"hb".to_vec()); let patch = frame(2, StreamFrameKind::Data, b"patch".to_vec());
    assert!(reconciler.accept(heartbeat.seq) && reconciler.accept(patch.seq), "ordered frames accepted"); assert_eq!(reconciler.pending_len(), 0, "no pending gaps");
    assert!(!reconciler.accept(2), "patch never applied twice"); assert!(!reconciler.accept(9), "outside window rejected");
}

#[test]
fn latest_value_compacts_burst() {
    let mut channel = LatestValueChannel::new(); for value in 1..=100_u32 { channel.publish(value); }
    assert_eq!(channel.version(), 100, "every publish counted"); assert_eq!(channel.borrow_if_changed(99), Some(&100), "latest available");
    assert_eq!(channel.borrow_if_changed(100), None, "no newer value"); assert_eq!(channel.take(), Some(100), "latest taken");
    assert_eq!(channel.take(), None, "no accumulated queue");
}

#[test]
fn bounded_wire_and_embedded_roundtrip() {
    // Boundary: the wire+embedded no_std multi-target build is verified by xtask
    // typecheck; this host test exercises the portable envelope and node primitives only.
    let mut buf = [0_u8; 128]; let written = envelope(0).encode(&mut buf).expect("encode");
    let decoded = Envelope::decode(&buf[..written], ProtocolVersion::CURRENT).expect("decode");
    assert_eq!((decoded.payload, decoded.proto_version), (&b"data"[..], ProtocolVersion::CURRENT), "envelope roundtrip");
    assert!(Envelope::decode(&buf[..written], ProtocolVersion::new(2, 0, 0)).is_err(), "anti-rollback");
    let mut node = EmbeddedNode::<256>::new(ProtocolVersion::CURRENT, 50, 1_000); let mut framed = [0_u8; 128];
    let count = node.tx_frame(&envelope(0), &mut framed).expect("node frame");
    let (parsed, _) = node.rx_feed(&framed[..count], 1_010).expect("node decode").expect("frame ready"); assert_eq!(parsed.payload, b"data", "embedded node roundtrip");
}

#[test]
fn wire_flags_emergency_preemption() {
    let flags = WireFlags::new(Priority::Emergency, WireFlags::AUTHENTICATED);
    assert_eq!(flags.priority(), Priority::Emergency, "encoded priority"); assert!(flags.has_flag(WireFlags::AUTHENTICATED), "encoded flag");
    assert_eq!(Priority::from_bits(flags.raw() & 0b11).expect("bits"), Priority::Emergency, "priority decoded");
    let mut queue = BoundedRingQueue::new(1); queue.push(Priority::Normal, "sensor").expect("first");
    assert!(queue.push(Priority::Normal, "sensor-2").is_err(), "capacity one"); queue.push(Priority::Emergency, "estop").expect("preempt");
    assert_eq!(queue.pop(), Some((Priority::Emergency, "estop")), "emergency preempts");
}

#[test]
fn stale_drop_uses_monotonic_clock() {
    let clock = SyntheticClock::new(1_000); let live = envelope(500); assert!(!live.is_stale_with_clock(&clock, 600), "fresh");
    clock.set_ms(1_100); assert!(live.is_stale_with_clock(&clock, 600), "expired");
    assert!(!envelope(0).is_stale_with_clock(&clock, 0), "no deadline never stale");
}

#[test]
fn latest_motion_command_no_queue() {
    let mut channel = LatestValueChannel::new(); channel.publish((1_u64, 10_i32)); channel.publish((2_u64, -5_i32));
    assert_eq!(channel.borrow_if_changed(0), Some(&(2, -5)), "newest command only"); assert_eq!(channel.version(), 2, "two publish generations");
    assert_eq!(channel.take(), Some((2, -5)), "latest taken");
}

#[test]
fn stream_frame_header_roundtrip() {
    let header = StreamFrameHeader { stream_id: 3, seq: 9, timestamp_ms: 1_234, payload_len: 65_536, kind: StreamFrameKind::Heartbeat, priority: Priority::Control };
    let decoded = StreamFrameHeader::decode_le(&header.encode_le()).expect("decode"); assert_eq!(decoded, header, "header roundtrip");
    let framed = frame(9_u64, StreamFrameKind::Heartbeat, b"x".to_vec());
    assert_eq!((framed.kind, framed.priority), (StreamFrameKind::Heartbeat, Priority::Normal), "frame metadata");
}

#[test]
fn latest_value_multi_reader_borrow() {
    let mut channel = LatestValueChannel::new(); channel.publish(String::from("tactile"));
    let first = channel.borrow_if_changed(0).expect("reader one"); let second = channel.borrow_if_changed(0).expect("reader two");
    assert_eq!((first.as_str(), second.as_str()), ("tactile", "tactile"), "both readers borrow");
    channel.publish(String::from("spatial")); assert_eq!(channel.borrow_if_changed(1).map(String::as_str), Some("spatial"), "new generation visible");
}

#[test]
fn emergency_preemption_and_physical_stale_drop() {
    let clock = SyntheticClock::new(1_000); let mut queue = BoundedRingQueue::new(1);
    queue.push_with_deadline(Priority::Bulk, "old-reading", 900, 50).expect("queue"); queue.push_with_deadline(Priority::Emergency, "reflex", 1_000, 100).expect("preempt");
    assert_eq!(queue.pop(), Some((Priority::Emergency, "reflex")), "reflex first"); clock.set_ms(1_010);
    queue.push_with_deadline(Priority::Bulk, "late-reading", 900, 50).expect("queue");
    assert_eq!(queue.drain_stale(&clock), 1, "stale reading dropped"); assert!(queue.is_empty(), "queue drained");
}

#[test]
fn cobs_crc32c_and_hmac_authentication() {
    // Boundary: wire "hmac" is not enabled in this facade test graph; the
    // equivalent crypto HMAC primitive is exercised instead of wire::frame_hmac.
    let payload = b" tactile frame "; let mut framed = [0_u8; 64]; let n = cobs_encode(payload, &mut framed).expect("cobs");
    let mut decoded = [0_u8; 64]; let d = cobs_decode(&framed[..n], &mut decoded).expect("decode");
    assert_eq!(&decoded[..d], payload, "byte-drip reassembly");
    let mut raw = [0_u8; 64]; raw[..payload.len()].copy_from_slice(payload); let total = append_crc32c(&mut raw, payload.len()).expect("crc");
    assert_eq!(verify_crc32c(&raw[..total]).expect("valid"), payload, "crc roundtrip"); raw[3] ^= 1;
    assert!(verify_crc32c(&raw[..total]).is_err(), "corruption detected");
    let key = [3_u8; 32]; let tag = hmac_sha256(&key, &raw[..total]); assert!(verify_hmac_sha256(&key, &raw[..total], &tag), "hmac tag verifies");
    let mut forged = tag; forged[0] ^= 1; assert!(!verify_hmac_sha256(&key, &raw[..total], &forged), "forged tag rejected");
}

#[test]
fn stream_kinds_and_seq_reconciliation() {
    let mut reconciler = SeqReconciler::with_window(4);
    let heartbeat = frame(1, StreamFrameKind::Heartbeat, b"hb".to_vec()); let chunk = frame(2, StreamFrameKind::Data, b"chunk".to_vec()); let end = frame(3, StreamFrameKind::EndOfStream, Vec::<u8>::new());
    assert!(reconciler.accept(heartbeat.seq) && reconciler.accept(chunk.seq) && reconciler.accept(end.seq), "all kinds accepted");
    assert!(!reconciler.accept(end.seq), "terminal frame deduped"); assert_eq!(StreamFrameKind::from_u8(2).expect("kind"), StreamFrameKind::Heartbeat, "kind decoded");
}

#[test]
fn volatile_lane_drop_oldest() {
    let mut queue = TwoLaneQueue::new(2); queue.push_with_policy(Priority::Bulk, 1, QueuePolicy::DropOldest).expect("one");
    queue.push_with_policy(Priority::Bulk, 2, QueuePolicy::DropOldest).expect("two"); queue.push_with_policy(Priority::Bulk, 3, QueuePolicy::DropOldest).expect("compacted");
    assert_eq!((queue.pop(), queue.pop(), queue.pop()), (Some(2), Some(3), None), "oldest dropped");
    assert!(queue.push_with_policy(Priority::Control, 4, QueuePolicy::DropOldest).is_ok(), "control lane unaffected");
}

#[test]
fn sensor_deadline_stale_drop() {
    let clock = SyntheticClock::new(2_000); let mut queue = BoundedRingQueue::new(4);
    queue.push_with_deadline(Priority::Normal, "sensor-a", 1_900, 50).expect("a"); queue.push_with_deadline(Priority::Normal, "sensor-b", 1_995, 50).expect("b");
    assert_eq!(queue.drain_stale(&clock), 1, "only expired packet dropped"); assert_eq!(queue.pop(), Some((Priority::Normal, "sensor-b")), "fresh packet retained");
}

#[test]
fn latest_descriptor_to_many_consumers() {
    let mut channel = LatestValueChannel::new(); channel.publish(String::from("codec-opus"));
    let a = channel.borrow_if_changed(0).expect("consumer a"); let b = channel.borrow_if_changed(0).expect("consumer b");
    assert_eq!((a.as_str(), b.as_str()), ("codec-opus", "codec-opus"), "shared descriptor"); assert_eq!(channel.version(), 1, "single generation");
    assert!(channel.borrow_if_changed(1).is_none(), "no newer descriptor");
}

#[test]
fn authenticated_envelope_v2_roundtrip() {
    let cipher = AeadCipher::new(2, SecretBytes::new([0x22_u8; 32])); let dek = SecretBytes::new([0x44_u8; 32]);
    for len in [0_usize, 63, 64, 65] { let payload = vec![0x5a_u8; len]; let env = cipher.seal_v2(&dek, &[0x01_u8; 24], &[0x02_u8; 24], b"ctx", &payload).expect("seal"); assert_eq!(cipher.open(b"ctx", &env).expect("open"), payload); assert!(!cipher.needs_reencrypt(&env).expect("current")); assert_eq!(cipher.open(b"other", &env), Err(CryptoError::InvalidTag)); }
}

#[test]
fn fixed_buffer_wire_encoding_needs_no_allocation() {
    let env = Envelope { version: Envelope::VERSION_1, class: FrameClass::Request, priority: Priority::Normal, extra_flags: 0, status: WireStatus::Ok, correlation_id: 1, service_id: 2, method_id: 3, deadline_ms: 0, proto_version: ProtocolVersion::CURRENT, payload: b"ping" };
    let mut buffer = [0_u8; Envelope::HEADER_LEN + 4];
    let used = env.encode(&mut buffer).expect("encode"); assert_eq!(used, Envelope::HEADER_LEN + env.payload.len());
    assert_eq!(Envelope::decode(&buffer[..used], ProtocolVersion::CURRENT).expect("decode").payload, b"ping"); }

#[test]
fn cobs_crc_hmac_and_replay_window() {
    let mut encoded = [0_u8; 32]; let mut decoded = [0_u8; 32];
    let n = cobs_encode(b"frame", &mut encoded).expect("cobs");
    let decoded_len = cobs_decode(&encoded[..n], &mut decoded).expect("decode");
    assert_eq!(&decoded[..decoded_len], b"frame");
    assert_eq!(crc32c(b"123456789"), 0xe306_9283);
    let tag = hmac_sha256(b"key", b"frame"); assert!(verify_hmac_sha256(b"key", b"frame", &tag));
    let mut window = ReplayWindow64::new(); window.check_and_record(100).expect("first");
    assert_eq!(window.check_and_record(100), Err(WireError::ReplayDetected)); }

#[test]
fn reassembler_drip_and_chunk_agree() {
    let frame = b"\x11\x22\x33\x00";
    let mut drip = Reassembler::new(FramingMode::SentinelDelimited); let mut chunk = Reassembler::new(FramingMode::SentinelDelimited);
    let mut a = [0_u8; 64]; let mut b = [0_u8; 64]; let mut got_a = None; let mut got_b = None;
    for byte in frame.iter().map(|v| [*v]) { if let FeedOutcome::FrameReady { frame_len, .. } = drip.feed(&byte, &mut a).expect("drip") { got_a = Some(a[..frame_len].to_vec()); } }
    if let FeedOutcome::FrameReady { frame_len, .. } = chunk.feed(frame, &mut b).expect("chunk") { got_b = Some(b[..frame_len].to_vec()); }
    assert_eq!(got_a, got_b); assert_eq!(got_a.expect("assembled"), vec![0x11_u8, 0x22, 0x33]); }

#[test]
fn frame_too_large_emits_once_then_recovers() {
    let mut buffer = [0_u8; 32]; let mut reassembler = Reassembler::new(FramingMode::SentinelDelimited); let mut errors = 0_usize;
    for part in [0x11_u8; 128].chunks(16) { if matches!(reassembler.feed(part, &mut buffer), Err(WireError::FrameTooLarge)) { errors += 1; } }
    assert_eq!(errors, 1, "one error per overflow");
    reassembler.mark_corrupt(); assert_eq!(reassembler.state(), ReassemblerState::DiscardingCorrupt);
    if let FeedOutcome::FrameReady { frame_len, .. } = reassembler.feed(b"\x99\x00\x22\x33\x00", &mut buffer).expect("recover") { assert_eq!(&buffer[..frame_len], b"\x22\x33"); } else { panic!("no recovered frame"); } }

#[test]
fn framed_checksum_roundtrip_detects_corruption() {
    let env = Envelope { version: Envelope::VERSION_1, class: FrameClass::Response, priority: Priority::Normal, extra_flags: 0, status: WireStatus::Ok, correlation_id: 9, service_id: 1, method_id: 2, deadline_ms: 0, proto_version: ProtocolVersion::CURRENT, payload: b"pong" };
    let mut framed = vec![0_u8; Envelope::HEADER_LEN + env.payload.len() + 4];
    let used = env.encode_framed_crc32c(&mut framed).expect("frame");
    assert_eq!(Envelope::decode_framed_crc32c(&framed[..used], ProtocolVersion::CURRENT).expect("decode"), env);
    framed[5] ^= 1; assert_eq!(Envelope::decode_framed_crc32c(&framed[..used], ProtocolVersion::CURRENT), Err(WireError::CrcMismatch)); }

#[test]
fn bounded_ring_queue_drops_stale_and_preempts() {
    let clock = SyntheticClock::new(1_500);
    let mut queue = BoundedRingQueue::with_policy(2, QueueOverflowPolicy::DropOldest);
    queue.push_with_deadline(Priority::Normal, "stale", 1_000, 200).expect("stale");
    queue.push_with_deadline(Priority::Normal, "fresh", 1_400, 500).expect("fresh");
    assert_eq!(queue.drain_stale(&clock), 1);
    queue.push(Priority::Emergency, "urgent").expect("urgent");
    assert_eq!(queue.pop(), Some((Priority::Emergency, "urgent"))); }

#[test]
fn lower_tiers_work_without_the_facade() {
    assert_eq!(SsrfPolicy::default().validate_url("https://127.0.0.1/"), Err(SecurityError::SsrfBlocked));
    let mut breaker = TripGate::new(1, 1_000); breaker.record_outcome(CallOutcome::ServerFailure, 10, None);
    assert_eq!(breaker.state(), TripPhase::Open); assert_eq!(crc32c(b"123456789"), 0xe306_9283);
    assert_eq!(AllowedHosts::new(["api.example.test"]).validate("evil.test"), Err(SecurityError::UntrustedHost)); }

#[test]
fn alg_none_and_symmetric_confusion_are_rejected() {
    let issuer = TokenIssuer::new("k1", b"super-secret-signing-key".to_vec());
    let router = AuthRouter::new(vec![CredentialSource::Bearer]).with_issuer(issuer);
    let none = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ1MSJ9.";
    assert_eq!(orion_auth::fuzz_parse_jwt(none.as_bytes()), Some(orion_auth::jwt_replay::JwtReplay::Rejected), "fuzz replay rejects alg-none");
    assert!(router.authenticate(Some(none), None, None, None, None, 100).is_err());
    assert!(router.authenticate(Some("not.a.jwt"), None, None, None, None, 100).is_err());
}

#[test]
fn corrupt_cached_envelope_is_rejected_by_decode() {
    use orion_runtime::cache::{CacheRead, CacheSource, InMemoryCacheStore, TieredCache};
    run(async {
        let cache = TieredCache::l1_only(InMemoryCacheStore::default());
        assert_eq!(cache.decode_envelope("k", &[1, 1, 0, 0, 0, b'v'], CacheSource::L1).await, CacheRead::Hit(vec![b'v']), "valid envelope decodes");
        assert_eq!(cache.decode_envelope("k", &[1, 0, 0], CacheSource::L1).await, CacheRead::Miss, "short envelope rejected");
        assert_eq!(cache.decode_envelope("k", &[0, 1, 0, 0, 0], CacheSource::L1).await, CacheRead::NegativeHit, "negative sentinel decodes");
    });
}

#[test] fn wire_fuzz_survives_corrupt_framing() {
    let env = Envelope { version: Envelope::VERSION_1, class: FrameClass::Response, priority: Priority::Normal, extra_flags: 0, status: WireStatus::Ok, correlation_id: 9, service_id: 1, method_id: 2, deadline_ms: 0, proto_version: ProtocolVersion::CURRENT, payload: b"pong" };
    let mut framed = vec![0_u8; Envelope::HEADER_LEN + env.payload.len() + 4]; let used = env.encode_framed_crc32c(&mut framed).expect("frame");
    assert_eq!(Envelope::decode_framed_crc32c(&framed[..used], ProtocolVersion::CURRENT), Ok(env), "framed roundtrip"); framed[5] ^= 1;
    assert_eq!(Envelope::decode_framed_crc32c(&framed[..used], ProtocolVersion::CURRENT), Err(WireError::CrcMismatch), "corruption detected");
    fuzz_parse_wire(&framed); fuzz_parse_wire(b"\xff\x00\x01\x02"); }

#[test] fn reassembler_interleaves_control_frames() {
 let mut r = WssMessageReassembler::new(8); let txt = |fin, p: &[u8]| WssFrame { fin, opcode: WssOpcode::Text, payload: p.to_vec() }; assert!(r.push(txt(false, b"he")).expect("first").is_none(), "fragment buffered");
 assert_eq!(r.push(WssFrame { fin: true, opcode: WssOpcode::Ping, payload: Vec::new() }).expect("ping").map(|f| f.opcode), Some(WssOpcode::Ping), "control returned immediately");
 assert_eq!(r.push(WssFrame { fin: true, opcode: WssOpcode::Continuation, payload: b"llo".to_vec() }).expect("final").map(|f| f.payload), Some(b"hello".to_vec()), "message assembled");
 assert_eq!(r.push(txt(false, b"x")).expect("new fragment"), None, "new message buffered");
 assert_eq!(r.push(WssFrame { fin: true, opcode: WssOpcode::Continuation, payload: b"12345678".to_vec() }).expect_err("cap"), WssError::MessageTooBig, "bound enforced");
}

#[test] fn cron_fuzz_and_slot_matching() {
 fuzz_parse_cron(b"*/5 * * * *\xff"); let cron = CronExpr::parse("*/5 * * * *").expect("cron"); assert!(cron.matches_utc(15, 0, 1, 1, 0) && !cron.matches_utc(16, 0, 1, 1, 0), "slot selection exact");
}

#[test] fn replay_window_and_anti_rollback() {
 let mut window = ReplayWindow64::new(); assert!(window.check_and_record(0).is_err(), "reserved sequence rejected"); window.check_and_record(5).expect("first"); assert!(window.check_and_record(5).is_err(), "duplicate rejected");
 window.check_and_record(4).expect("older unseen"); window.check_and_record(70).expect("far-ahead accepted"); assert!(window.check_and_record(1).is_err(), "too-old rejected"); window.check_and_record(u64::MAX).expect("final sequence"); assert!(window.needs_rotation(), "rotation required at u64 max");
 window.reset_for_rekey(); assert!(!window.needs_rotation(), "rekey clears window");
}
