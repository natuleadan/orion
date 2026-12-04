//! Deterministic property-based and adversarial tests for `orion-contracts`.

use orion_contracts::test_util::Xoshiro256StarStar;
use orion_contracts::{
    Constraint, DecodedStr, Decimal, DomainError, EntropySource, ErrorKind, DomainErrorExt,
    MAX_CHUNK_BYTES, MIN_CHUNK_BYTES, MaxBytes, Patch, Priority, ProtocolVersion, StreamFrameHeader,
    StreamFrameKind, SyncRunner, Timestamp, Uuid, validate_chunk_len,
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
        payload_len: MIN_CHUNK_BYTES,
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

    let filtered: Result<(), DomainError> = Err(DomainError::new(
        ErrorKind::Forbidden,
        "DENIED",
        "forbidden",
    ))
    .with_filter(
        |err| err.kind() == ErrorKind::Forbidden,
        |_| DomainError::new(ErrorKind::NotFound, "MASKED", "not found"),
    );
    assert_eq!(filtered.unwrap_err().code(), "DENIED");
    let masked: Result<(), DomainError> = Err(DomainError::new(
        ErrorKind::Forbidden,
        "DENIED",
        "forbidden",
    ))
    .with_filter(
        |err| err.kind() == ErrorKind::NotFound,
        |_| DomainError::new(ErrorKind::NotFound, "MASKED", "not found"),
    );
    assert_eq!(masked.unwrap_err().code(), "MASKED");
}

#[test]
fn define_dto_generates_schema_descriptor() {
    use orion_contracts::{
        DescribeSchema, Presence, PrimitiveKind, SchemaNode, Sensitivity, define_dto,
    };

    static LOGIN_SCHEMA: SchemaNode = SchemaNode::Primitive(PrimitiveKind::Str);
    define_dto! {
        pub struct AccessCredentialView {
            pub subject: String => {
                schema: &LOGIN_SCHEMA,
                presence: Presence::Required,
                sensitivity: Sensitivity::Pii,
                constraints: &[],
            },
        }
    }

    let descriptor = AccessCredentialView::schema();
    assert_eq!(descriptor.name, "AccessCredentialView");
    assert_eq!(descriptor.fields.len(), 1);
    assert_eq!(descriptor.fields[0].name, "subject");
    assert_eq!(descriptor.fields[0].sensitivity, Sensitivity::Pii);
}

#[test]
fn property_suite_exercises_contracts_deterministically_over_1000_cases() {
    use orion_contracts::test_util::{Shrinker, SyntheticClock, Xoshiro256StarStar};
    use orion_contracts::{
        CapabilityManifest, Constraint, DecodedStr, Decimal, Patch, ProtocolVersion,
        StreamFrameHeader, StreamFrameKind, Priority,
    };

    let mut rng = Xoshiro256StarStar::from_env_or_default(0x004f_5249_4f4e_0001);
    let clock = SyntheticClock::new(1_000);

    for idx in 0..1_000_u64 {
        let a = rng.gen_range_i64(-100_000, 100_000);
        let d = Decimal::new(i128::from(a), u8::try_from(idx % 5).unwrap_or(0))
            .expect("valid decimal");
        assert_eq!(d.mantissa(), i128::from(a));

        let patch: Patch<i64> = match idx % 3 {
            0 => Patch::Absent,
            1 => Patch::Null,
            _ => Patch::Value(a),
        };
        assert_eq!(patch.is_value(), idx % 3 == 2);

        let v_hi = ProtocolVersion::new(2, u16::try_from(idx % 10).unwrap_or(0), 0);
        let v_lo = ProtocolVersion::new(1, 0, 0);
        assert!(v_hi.is_compatible_with(ProtocolVersion::new(2, 0, 0)));
        assert!(!v_lo.is_compatible_with(v_hi));

        let mut local_features = std::collections::BTreeSet::new();
        local_features.insert(String::from("rest"));
        local_features.insert(String::from("wss"));
        local_features.insert(String::from("unknown_x"));
        let mut remote_features = std::collections::BTreeSet::new();
        remote_features.insert(String::from("wss"));
        remote_features.insert(String::from("grpc"));
        let local = CapabilityManifest {
            protocol_version: v_hi,
            min_supported_version: ProtocolVersion::new(2, 0, 0),
            max_frame_bytes: 4_096,
            max_concurrent_streams: 16,
            features: local_features,
        };
        let remote = CapabilityManifest {
            protocol_version: ProtocolVersion::new(
                2,
                u16::try_from(idx % 10).unwrap_or(0),
                5,
            ),
            min_supported_version: ProtocolVersion::new(2, 0, 0),
            max_frame_bytes: 4_096,
            max_concurrent_streams: 16,
            features: remote_features,
        };
        let agreed = local.intersect(&remote).expect("compatible manifest");
        assert!(agreed.features.contains("wss"));

        let header = StreamFrameHeader {
            stream_id: rng.next_u64(),
            seq: idx,
            timestamp_ms: clock.get_ms(),
            payload_len: MIN_CHUNK_BYTES + (idx % 1_024),
            kind: StreamFrameKind::Data,
            priority: Priority::Normal,
        };
        assert_eq!(
            StreamFrameHeader::decode_le(&header.encode_le()).expect("roundtrip"),
            header
        );
        clock.advance_ms(1);
    }

    assert!(DecodedStr::parse("   ", MaxBytes::new(128), &[Constraint::NonBlank]).is_err());
    assert!(
        Constraint::Length { min: 3, max: 100 }
            .validate_str("ab")
            .is_err()
    );
    let shrunk = Shrinker::shrink_u64(100);
    assert_eq!(shrunk.first(), Some(&0));
    assert!(shrunk.iter().all(|n| *n < 100 || *n == 0));
}

#[test]
fn portable_atomic_and_monotonic_clock_ports_hold() {
    use orion_contracts::{MonotonicClockPort, PortableAtomicU64};

    struct StubEpochClock(u64);
    impl MonotonicClockPort for StubEpochClock {
        fn now_ms(&self) -> u64 {
            self.0
        }
    }
    assert_eq!(StubEpochClock(1_250).now_ms(), 1_250);

    let counter = PortableAtomicU64::new(0);
    assert_eq!(counter.load(), 0);
    assert_eq!(counter.fetch_add(41), 0);
    counter.store(7);
    assert_eq!(counter.load(), 7);
}

#[test]
fn operation_invoker_stub_roundtrip_and_peer_credentials() {
    use core::future::Future;
    use std::task::{Context, Poll};
    use orion_contracts::{
        BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, OperationCall,
        OperationInvoker, OperationOutput, PeerCredentials, ProjectionRole, ReadConsistency,
        TenantScope, Uuid,
    };

    struct EchoInvoker;
    impl OperationInvoker for EchoInvoker {
        fn invoke<'a>(
            &'a self,
            _ctx: &'a CallContext,
            call: OperationCall,
        ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
            Box::pin(async move {
                Ok(OperationOutput {
                    status: 200,
                    payload: call.payload,
                    metadata: call.metadata,
                })
            })
        }
    }

    fn poll_once<Fut: Future>(fut: Fut) -> Fut::Output {
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut pinned = core::pin::pin!(fut);
        match pinned.as_mut().poll(&mut cx) {
            Poll::Ready(out) => out,
            Poll::Pending => panic!("stub invoker must resolve immediately"),
        }
    }

    let ctx = CallContext::new(
        TenantScope::Global,
        CorrelationId::new(Uuid::new_v4_from_entropy([7_u8; 16])),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Public,
    );
    let call = OperationCall {
        operation: String::from("orders.create"),
        payload: b"{}".to_vec(),
        metadata: std::collections::BTreeMap::new(),
    };
    let out = poll_once(EchoInvoker.invoke(&ctx, call)).expect("invoke");
    assert_eq!(out.status, 200);
    assert_eq!(out.payload, b"{}");

    let creds = PeerCredentials { uid: 1000, gid: 1000, pid: Some(42) };
    assert_eq!(creds.uid, 1000);
    assert_eq!(creds, PeerCredentials { uid: 1000, gid: 1000, pid: Some(42) });
}


#[test]
fn sync_runner_gat_output_borrows_from_the_request() {
    struct BorrowingRunner;

    impl SyncRunner<Vec<u8>> for BorrowingRunner {
        type Output<'a> = &'a [u8] where Self: 'a, Vec<u8>: 'a;

        fn run<'a>(&'a self, req: &'a Vec<u8>) -> Result<Self::Output<'a>, DomainError> {
            Ok(&req[..2])
        }
    }

    let runner = BorrowingRunner;
    let request = vec![1_u8, 2, 3, 4];
    let output = runner.run(&request).expect("borrowed output");
    assert!(core::ptr::eq(output.as_ptr(), request.as_ptr()));
    assert_eq!(output, &[1, 2]);
}

#[test]
fn stream_chunk_range_is_exact_and_enforced_on_decode() {
    assert_eq!(MIN_CHUNK_BYTES, 65_536, "minimum chunk must be 64 KiB");
    assert_eq!(MAX_CHUNK_BYTES, 1_048_576, "maximum chunk must be 1 MiB");

    for (len, expected) in [
        (65_535_u64, false),
        (65_536, true),
        (65_537, true),
        (1_048_576, true),
        (1_048_577, false),
        (u64::MAX, false),
    ] {
        assert_eq!(
            validate_chunk_len(len).is_ok(),
            expected,
            "chunk length {len}"
        );
    }

    let header = StreamFrameHeader {
        stream_id: 7,
        seq: 9,
        timestamp_ms: 1_234,
        payload_len: MIN_CHUNK_BYTES,
        kind: StreamFrameKind::Data,
        priority: Priority::Emergency,
    };
    let encoded = header.encode_le();
    assert_eq!(encoded.len(), 34, "header must stay binary and fixed width");
    assert_eq!(&encoded[24..32], &MIN_CHUNK_BYTES.to_le_bytes());
    assert_eq!(encoded[32], StreamFrameKind::Data.to_u8());
    assert_eq!(
        StreamFrameHeader::decode_le(&encoded).expect("in-range decode"),
        header
    );

    for rejected in [65_535_u64, 1_048_577, u64::MAX] {
        let mut bad = header;
        bad.payload_len = rejected;
        let bytes = bad.encode_le();
        assert!(
            StreamFrameHeader::decode_le(&bytes).is_err(),
            "decode must reject out-of-range payload_len {rejected}"
        );
    }

    let mut bad_kind = encoded;
    bad_kind[32] = u8::MAX;
    assert!(
        StreamFrameHeader::decode_le(&bad_kind).is_err(),
        "decode must reject an invalid frame kind byte"
    );
}
