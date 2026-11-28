//! Frozen golden vectors for portable wire encoding, framing, replay, and bounded queues.

use orion_contracts::test_util::SyntheticClock;
use orion_contracts::{Priority, ProtocolVersion, WireFlags};
use orion_wire::{
    BoundedRingQueue, Envelope, FrameClass, MAX_METADATA_ENTRIES, QueueOverflowPolicy,
    ReplayWindow64, WireError, WireStatus, append_crc16, append_crc32c, cobs_decode, cobs_encode,
    crc16_ccitt, crc32c, decode_varint_u32, decode_varint_u64, encode_bounded_metadata,
    encode_varint_u64, validate_bounded_metadata, validate_tlv_slice, validate_tlv_utf8_string,
    verify_crc16, verify_crc32c, zigzag_decode_i64, zigzag_encode_i64,
};

#[test]
fn varint_zigzag_canonical_and_overlong_rejection() {
    let mut buf = [0_u8; 16];
    for val in [0_u64, 1, 127, 128, 16_384, u64::from(u32::MAX), u64::MAX] {
        let len = encode_varint_u64(val, &mut buf).expect("encode");
        let (dec, used) = decode_varint_u64(&buf[..len]).expect("decode");
        assert_eq!(dec, val);
        assert_eq!(used, len);
    }
    assert_eq!(decode_varint_u64(&[0x80, 0x00]), Err(WireError::InvalidVarint));
    assert_eq!(
        decode_varint_u32(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x01]),
        Err(WireError::InvalidVarint)
    );
    for s in [0_i64, 1, -1, i64::MIN, i64::MAX] {
        assert_eq!(zigzag_decode_i64(zigzag_encode_i64(s)), s);
    }
}

#[test]
fn cobs_and_crc_roundtrip_with_single_bit_flip_detection() {
    let mut enc = [0_u8; 300];
    let mut dec = [0_u8; 300];
    for payload in [
        &[][..],
        &[0x00][..],
        &[0x00, 0x00, 0x11, 0x00][..],
        &[0xaa; 254][..],
        &[0xaa; 255][..],
    ] {
        let n = cobs_encode(payload, &mut enc).expect("cobs encode");
        assert!(!enc[..n].contains(&0x00));
        let m = cobs_decode(&enc[..n], &mut dec).expect("cobs decode");
        assert_eq!(&dec[..m], payload);
    }
    assert_eq!(cobs_decode(&[0x00], &mut dec), Err(WireError::InvalidCobs));
    assert_eq!(crc32c(b"123456789"), 0xe306_9283);
    assert_eq!(crc16_ccitt(b"123456789"), 0x29b1);

    let mut framed32 = [0_u8; 32];
    framed32[..9].copy_from_slice(b"123456789");
    let n32 = append_crc32c(&mut framed32, 9).expect("crc32c");
    assert_eq!(verify_crc32c(&framed32[..n32]).expect("ok"), b"123456789");
    framed32[2] ^= 0x01;
    assert_eq!(verify_crc32c(&framed32[..n32]), Err(WireError::CrcMismatch));

    let mut framed16 = [0_u8; 32];
    framed16[..9].copy_from_slice(b"123456789");
    let n16 = append_crc16(&mut framed16, 9).expect("crc16");
    assert_eq!(verify_crc16(&framed16[..n16]).expect("ok"), b"123456789");
    framed16[0] ^= 0x80;
    assert_eq!(verify_crc16(&framed16[..n16]), Err(WireError::CrcMismatch));
}

#[test]
fn tlv_all_wire_types_utf8_and_envelope_metadata_roundtrip() {
 // 1-byte and 2-byte tags covering Varint(0), Fixed64(1), LengthDelimited(2), Fixed32(5).
    let tlv = [
        0x08, 0x96, 0x01, // field 1 Varint
        0x11, 1, 2, 3, 4, 5, 6, 7, 8, // field 2 Fixed64
        0x1a, 0x02, b'o', b'k', // field 3 LengthDelimited
        0x85, 0x01, 1, 2, 3, 4, // field 16 (2-byte tag) Fixed32
    ];
    assert_eq!(validate_tlv_slice(&tlv, 0).expect("tlv"), 4);
    assert_eq!(validate_tlv_slice(&[0x0b], 0), Err(WireError::InvalidWireType));
    assert_eq!(validate_tlv_slice(&[], 9), Err(WireError::DepthExceeded));
    assert_eq!(validate_tlv_utf8_string(b"valid").expect("utf8"), "valid");
    assert_eq!(validate_tlv_utf8_string(&[0xff, 0xfe]), Err(WireError::InvalidUtf8));

    let env = Envelope {
        version: Envelope::VERSION_1,
        class: FrameClass::Response,
        priority: Priority::Control,
        extra_flags: WireFlags::COMPRESSED | WireFlags::AUTHENTICATED,
        status: WireStatus::Ok,
        correlation_id: 42,
        service_id: 1,
        method_id: 2,
        deadline_ms: 500,
        proto_version: ProtocolVersion::new(1, 2, 0),
        payload: b"pong",
    };
    let mut framed = vec![0_u8; Envelope::HEADER_LEN + env.payload.len() + 4];
    let n = env.encode_framed_crc32c(&mut framed).expect("encode framed");
    let dec = Envelope::decode_framed_crc32c(&framed[..n], ProtocolVersion::new(1, 0, 0))
        .expect("decode framed");
    assert_eq!(dec, env);
    framed[5] ^= 0x01;
    assert_eq!(
        Envelope::decode_framed_crc32c(&framed[..n], ProtocolVersion::new(1, 0, 0)),
        Err(WireError::CrcMismatch)
    );

    let mut bad_ver = vec![0_u8; Envelope::HEADER_LEN + 4];
    let _ = env.encode(&mut bad_ver).expect("enc");
    bad_ver[0] = 99;
    assert_eq!(
        Envelope::decode(&bad_ver, ProtocolVersion::CURRENT),
        Err(WireError::UnsupportedVersion(99))
    );

    let mut meta_buf = [0_u8; 300];
    let mlen = encode_bounded_metadata(&[("k1", "v1"), ("k2", "v2")], &mut meta_buf).expect("meta");
    assert_eq!(validate_bounded_metadata(&meta_buf[..mlen]).expect("valid"), 2);
    let too_many: Vec<(&str, &str)> = (0..=MAX_METADATA_ENTRIES).map(|_| ("k", "v")).collect();
    assert_eq!(
        encode_bounded_metadata(&too_many, &mut meta_buf),
        Err(WireError::MetadataTooLarge)
    );
}

#[test]
fn clock_stale_drop_and_bounded_queue_policies() {
    let clock = SyntheticClock::new(1_500);
    let live = Envelope {
        version: Envelope::VERSION_1,
        class: FrameClass::Request,
        priority: Priority::Emergency,
        extra_flags: 0,
        status: WireStatus::Ok,
        correlation_id: 1,
        service_id: 1,
        method_id: 1,
        deadline_ms: 500,
        proto_version: ProtocolVersion::new(1, 0, 0),
        payload: b"cmd",
    };
    assert!(live.is_stale_with_clock(&clock, 1_000));
    assert!(!live.is_stale_with_clock(&clock, 1_100));

    let mut q = BoundedRingQueue::with_policy(2, QueueOverflowPolicy::DropOldest);
    q.push_with_deadline(Priority::Normal, "stale", 1_000, 200).expect("n1");
    q.push_with_deadline(Priority::Normal, "fresh", 1_400, 500).expect("n2");
    assert_eq!(q.drain_stale(&clock), 1);
    assert_eq!(q.len(), 1);
    q.push(Priority::Normal, "n3").expect("n3");
    q.push(Priority::Emergency, "e1").expect("e1");
    q.push(Priority::Emergency, "e2").expect("e2");
    assert_eq!(q.pop(), Some((Priority::Emergency, "e1")));
    assert_eq!(q.pop(), Some((Priority::Emergency, "e2")));
}

#[test]
#[cfg(feature = "hmac")]
fn authenticated_envelope_and_signed_manifest_anti_rollback() {
    use orion_wire::SignedProtocolManifest;

    let key = [0x11_u8; 32];
    let env = Envelope {
        version: Envelope::VERSION_1,
        class: FrameClass::Request,
        priority: Priority::Normal,
        extra_flags: 0,
        status: WireStatus::Ok,
        correlation_id: u64::MAX,
        service_id: 1,
        method_id: 2,
        deadline_ms: 0,
        proto_version: ProtocolVersion::CURRENT,
        payload: b"auth-ok",
    };
    let mut buf = [0_u8; 128];
    let n = env.encode_authenticated(&key, &mut buf).expect("auth enc");
    let mut replay = ReplayWindow64::new();
    let dec = Envelope::decode_authenticated(&buf[..n], &key, ProtocolVersion::CURRENT, &mut replay)
        .expect("auth dec");
    assert_eq!(dec, env);
    assert!(replay.needs_rotation());
    assert_eq!(replay.check_and_record(1), Err(WireError::RotationRequired));
    replay.reset_for_rekey();
    replay.check_and_record(1).expect("rekeyed");

    let mut tampered = buf;
    tampered[n - 1] ^= 0xff;
    assert_eq!(
        Envelope::decode_authenticated(&tampered[..n], &key, ProtocolVersion::CURRENT, &mut replay),
        Err(WireError::HmacMismatch)
    );

    let manifest = SignedProtocolManifest::sign(&key, ProtocolVersion::new(1, 2, 0), 5);
    manifest
        .verify_anti_rollback(&key, ProtocolVersion::new(1, 0, 0), 4)
        .expect("valid manifest");
    assert_eq!(
        manifest.verify_anti_rollback(&key, ProtocolVersion::new(1, 0, 0), 6),
        Err(WireError::AntiRollbackRejected)
    );
}
