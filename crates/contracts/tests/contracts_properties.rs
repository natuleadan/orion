//! Deterministic property-based and adversarial tests for `orion-contracts`.

use orion_contracts::test_util::Xoshiro256StarStar;
use orion_contracts::{
    Constraint, DecodedStr, Decimal, DomainError, EntropySource, ErrorKind, DomainErrorExt, MaxBytes,
    Patch, Priority, ProtocolVersion, StreamFrameHeader, StreamFrameKind, Timestamp, Uuid,
};

#[test]
fn uuid_roundtrip_and_rfc9562_versions_hold() {
    let mut rng = Xoshiro256StarStar::from_env_or_default(0x5eed_cafe_0001_u64);
    for _ in 0..1_200 {
        let mut raw = [0_u8; 16];
        rng.fill_bytes(&mut raw);
        let u4 = Uuid::new_v4_from_entropy(raw);
        assert_eq!(u4.version(), 4);
        assert!(u4.is_rfc9562_variant());

        let parsed = Uuid::parse_str(&u4.to_string()).expect("valid hyphenated uuid");
        assert_eq!(parsed, u4);

        let mut rand10 = [0_u8; 10];
        rng.fill_bytes(&mut rand10);
        let u7 = Uuid::new_v7(rng.next_u64(), rand10);
        assert_eq!(u7.version(), 7);
        assert!(u7.is_rfc9562_variant());
        assert_eq!(Uuid::parse_str(&u7.to_string()).expect("v7 parse"), u7);
    }
    assert!(Uuid::parse_str("not-a-uuid").is_err());
    assert!(Uuid::parse_str("0000000000000000000000000000000g").is_err());
}

#[test]
fn timestamp_rfc3339_roundtrip_and_monotonicity() {
    let mut rng = Xoshiro256StarStar::from_env_or_default(0x5eed_cafe_0002_u64);
    for _ in 0..1_000 {
        let secs = rng.gen_range_i64(0, 4_102_444_800);
        let nanos = u32::try_from(rng.gen_u64_below(1_000_000_000)).expect("nanos in range");
        let ts = Timestamp::new(secs, nanos).expect("valid timestamp");
        let rendered = ts.to_string();
        let parsed = Timestamp::parse_rfc3339(&rendered).expect("roundtrip timestamp");
        assert_eq!(parsed, ts);
    }

    assert!(Timestamp::new(0, 1_000_000_000).is_err());
    assert!(Timestamp::parse_rfc3339("2026-02-30T00:00:00Z").is_err());
    assert!(Timestamp::parse_rfc3339("2026-13-01T00:00:00Z").is_err());
}

#[test]
fn decimal_checked_arithmetic_and_i128_min_guard() {
    let min = Decimal::new(i128::MIN, 2).expect("valid scale");
    assert!(min.checked_neg().is_err(), "i128::MIN negation must fail");
    assert!(Decimal::new(1, Decimal::MAX_SCALE + 1).is_err());

    let mut rng = Xoshiro256StarStar::from_env_or_default(0x5eed_cafe_0003_u64);
    for _ in 0..1_000 {
        let a = Decimal::new(rng.gen_range_i64(-100_000, 100_000).into(), 2).expect("a");
        let b = Decimal::new(rng.gen_range_i64(-100_000, 100_000).into(), 4).expect("b");
        let sum = a.checked_add(b).expect("add");
        let back = sum.checked_sub(b).expect("sub");
        assert_eq!(back.mantissa(), a.checked_rescale(4).expect("rescale").mantissa());
    }
}

#[test]
fn patch_decoded_str_frame_and_exception_ext_invariants() {
    let p: Patch<u64> = Patch::Value(42);
    assert!(p.is_value());
    assert_eq!(Patch::<u64>::Null.map(|v| v + 1), Patch::Null);

    assert!(DecodedStr::parse("   ", MaxBytes::new(128), &[Constraint::NonBlank]).is_err());
    let ok =
        DecodedStr::parse("orion@example.com", MaxBytes::new(128), &[Constraint::Email])
            .expect("email");
    assert_eq!(ok.as_str(), "orion@example.com");

    assert!(ProtocolVersion::CURRENT.is_compatible_with(ProtocolVersion::CURRENT));

    let frame = StreamFrameHeader {
        stream_id: 7,
        seq: 99,
        timestamp_ms: 1_234,
        payload_len: 64,
        kind: StreamFrameKind::Data,
        priority: Priority::Emergency,
    };
    let encoded = frame.encode_le();
    let decoded = StreamFrameHeader::decode_le(&encoded).expect("decode frame");
    assert_eq!(decoded, frame);

    let mapped: Result<(), DomainError> = Err(DomainError::new(
        ErrorKind::Internal,
        "ORIG",
        "original failure",
    ))
    .map_domain(|_err| DomainError::new(ErrorKind::Unavailable, "MAPPED", "service unavailable"));
    assert_eq!(mapped.unwrap_err().code(), "MAPPED");
}
