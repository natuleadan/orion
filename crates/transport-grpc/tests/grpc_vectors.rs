//! gRPC framing, per-method circuit breaker, and corpus replay tests for `orion-transport-grpc`.

use std::fs;
use std::path::Path;

use orion_transport_grpc::{
    DEFAULT_MAX_GRPC_MESSAGE_BYTES, GrpcClient, GrpcCompression, GrpcStatus, decode_grpc_frame,
    encode_grpc_frame, fuzz_parse_grpc,
};

#[test]
fn grpc_frame_4mib_cap_and_per_method_breaker_4xx_isolation() {
    let framed = encode_grpc_frame(
        GrpcCompression::Uncompressed,
        b"hello-grpc",
        DEFAULT_MAX_GRPC_MESSAGE_BYTES,
    )
    .expect("encode");
    let (compressed, body) = decode_grpc_frame(&framed, DEFAULT_MAX_GRPC_MESSAGE_BYTES)
        .expect("decode");
    assert!(!compressed);
    assert_eq!(body, b"hello-grpc");

    assert_eq!(
        encode_grpc_frame(GrpcCompression::Uncompressed, b"12345", 4),
        Err(GrpcStatus::ResourceExhausted)
    );

    let mut client = GrpcClient::new(2, 1_000);
 // 4xx-class InvalidArgument never trips per-method breaker.
    for t in [10_u64, 20, 30] {
        client.allow_method("/orion.v1.Auth/Verify", t).expect("allowed");
        client.record_status("/orion.v1.Auth/Verify", GrpcStatus::InvalidArgument, t);
    }
    client.allow_method("/orion.v1.Auth/Verify", 40).expect("still closed");

 // 5xx-class Unavailable opens only that method's breaker, leaving other methods healthy.
    client.record_status("/orion.v1.Auth/Verify", GrpcStatus::Unavailable, 100);
    client.record_status("/orion.v1.Auth/Verify", GrpcStatus::Unavailable, 110);
    assert_eq!(
        client.allow_method("/orion.v1.Auth/Verify", 200),
        Err(GrpcStatus::Unavailable)
    );
    client.allow_method("/orion.v1.Health/Check", 200).expect("isolated method");
}

#[test]
fn replay_frozen_grpc_frames_corpus_with_assertions() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/frames");
    let mut count = 0_usize;
    for entry in fs::read_dir(&dir).expect("corpus/frames").flatten() {
        if entry.path().is_file() {
            let bytes = fs::read(entry.path()).expect("seed");
            fuzz_parse_grpc(&bytes);
            count += 1;
        }
    }
    assert!(count >= 4, "corpus/frames must have at least 4 seeds");
    let ok_seed = fs::read(dir.join("seed_04_ok.bin")).expect("seed_04_ok");
    let (comp, payload) = decode_grpc_frame(&ok_seed, 1_024).expect("valid frame");
    assert!(!comp);
    assert_eq!(payload, b"ping");
    let bad_flag = fs::read(dir.join("seed_05_bad_comp_flag.bin")).expect("seed_05");
    assert!(decode_grpc_frame(&bad_flag, 1_024).is_err());
}
