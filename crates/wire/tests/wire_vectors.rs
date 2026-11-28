//! Frozen golden vectors for `orion-wire`.

use orion_contracts::{Priority, ProtocolVersion};
use orion_wire::{
    Envelope, FrameClass, WireError, WireStatus, cobs_decode, cobs_encode, crc32c,
    decode_varint_u32, decode_varint_u64, encode_varint_u64, validate_tlv_slice,
    zigzag_decode_i64, zigzag_encode_i64,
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

    // Overlong varint (> 5B for u32, > 10B for u64, or trailing zero byte) rejected.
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
fn cobs_and_crc32c_roundtrip_and_bit_flip() {
    let mut enc = [0_u8; 300];
    let mut dec = [0_u8; 300];
    for payload in [&[][..], &[0x00][..], &[0x00, 0x00, 0x11, 0x00][..], &[0xaa; 255][..]] {
        let n = cobs_encode(payload, &mut enc).expect("cobs encode");
        assert!(!enc[..n].contains(&0x00));
        let m = cobs_decode(&enc[..n], &mut dec).expect("cobs decode");
        assert_eq!(&dec[..m], payload);
    }
    assert_eq!(cobs_decode(&[0x00], &mut dec), Err(WireError::InvalidCobs));

    let crc = crc32c(b"123456789");
    assert_eq!(crc, 0xe306_9283);
}

#[test]
fn tlv_and_envelope_roundtrip_with_anti_rollback() {
    // Valid TLV: tag(field=1, Varint=0) -> 0x08, val=150 -> [0x96, 0x01]
    assert_eq!(validate_tlv_slice(&[0x08, 0x96, 0x01], 0).expect("tlv"), 1);
    // Forbidden wire type 3 (StartGroup) rejected
    assert_eq!(
        validate_tlv_slice(&[0x0b], 0),
        Err(WireError::InvalidWireType)
    );
    assert_eq!(validate_tlv_slice(&[], 9), Err(WireError::DepthExceeded));

    let env = Envelope {
        version: Envelope::VERSION_1,
        class: FrameClass::Request,
        priority: Priority::Control,
        status: WireStatus::Ok,
        correlation_id: 42,
        service_id: 1,
        method_id: 2,
        deadline_ms: 500,
        proto_version: ProtocolVersion::new(1, 2, 0),
        payload: b"ping",
    };
    let mut exact = vec![0_u8; Envelope::HEADER_LEN + env.payload.len()];
    let n = env.encode(&mut exact).expect("encode exact");
    let dec = Envelope::decode(&exact[..n], ProtocolVersion::new(1, 0, 0)).expect("decode");
    assert_eq!(dec, env);
    assert_eq!(
        Envelope::decode(&exact[..n], ProtocolVersion::new(2, 0, 0)),
        Err(WireError::AntiRollbackRejected)
    );
    assert!(matches!(
        env.encode(&mut [0_u8; 8]),
        Err(WireError::BufferTooSmall { .. })
    ));
}

#[test]
fn envelope_stale_drop_evaluates_deadline() {
    let live = Envelope {
        version: Envelope::VERSION_1,
        class: FrameClass::Request,
        priority: Priority::Emergency,
        status: WireStatus::Ok,
        correlation_id: 1,
        service_id: 1,
        method_id: 1,
        deadline_ms: 500,
        proto_version: ProtocolVersion::new(1, 0, 0),
        payload: b"cmd",
    };
    assert!(!live.is_stale(1_400, 1_000));
    assert!(live.is_stale(1_500, 1_000));
    assert!(live.is_stale(2_000, 1_000));
    let no_deadline = Envelope { deadline_ms: 0, ..live };
    assert!(!no_deadline.is_stale(u64::MAX, 0));
}

#[test]
#[cfg(feature = "hmac")]
fn frame_hmac_is_deterministic_and_keyed() {
    use orion_wire::frame_hmac;

    let tag_a = frame_hmac(&[0x11_u8; 32], b"frame-bytes");
    let tag_b = frame_hmac(&[0x11_u8; 32], b"frame-bytes");
    assert_eq!(tag_a, tag_b);
    assert_ne!(tag_a, frame_hmac(&[0x22_u8; 32], b"frame-bytes"));
    assert_ne!(tag_a, frame_hmac(&[0x11_u8; 32], b"other-bytes"));
}
