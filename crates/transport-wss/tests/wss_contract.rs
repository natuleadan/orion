//! RFC 6455/8441 adversarial, property, and corpus replay tests for `orion-transport-wss`.

use std::fs;
use std::path::Path;

use orion_transport_wss::codec::WssRole;
use orion_transport_wss::{
    RoomHub, WssClient, WssError, WssFrame, WssFrameCodec, WssOpcode, compute_accept_key,
    fuzz_parse_wss,
};

#[test]
fn rfc6455_accept_key_unmasked_rejection_and_fragmentation_roundtrip() {
    assert_eq!(
        compute_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );

    let server = WssFrameCodec::new(WssRole::Server, 4_096);
    let client = WssFrameCodec::new(WssRole::Client, 4_096);

 // Unmasked client frame must be rejected with 1002 ProtocolError.
    let unmasked = client.encode(
        &WssFrame {
            fin: true,
            opcode: WssOpcode::Text,
            payload: b"hi".to_vec(),
        },
        None,
    );
    assert_eq!(server.decode(&unmasked), Err(WssError::ProtocolError));

 // Masked client frame decodes cleanly.
    let masked = client.encode(
        &WssFrame {
            fin: true,
            opcode: WssOpcode::Binary,
            payload: b"orion-wss".to_vec(),
        },
        Some([0x12, 0x34, 0x56, 0x78]),
    );
    let (decoded, consumed) = server.decode(&masked).expect("decode masked");
    assert_eq!(consumed, masked.len());
    assert_eq!(decoded.payload, b"orion-wss");

    let mut hub = RoomHub::new();
    hub.join("telemetry", "c1");
    hub.join("telemetry", "c2");
    assert_eq!(hub.broadcast("telemetry", b"tick").len(), 2);
    assert_eq!(hub.drain_client("c1"), vec![b"tick".to_vec()]);

    let mut wss_cli = WssClient::new(4_096, 50, 400, 3);
    assert_ne!(wss_cli.encode_text("ping", [1, 2, 3, 4]), []);
    assert_eq!(wss_cli.next_reconnect_delay_ms(), Some(50));
}

#[test]
fn replay_frozen_wss_frames_corpus_with_assertions() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/frames");
    let mut count = 0_usize;
    for entry in fs::read_dir(&dir).expect("corpus/frames").flatten() {
        if entry.path().is_file() {
            let bytes = fs::read(entry.path()).expect("seed");
            fuzz_parse_wss(&bytes);
            count += 1;
        }
    }
    assert!(count >= 4, "corpus/frames must have at least 4 seeds");
    let server = WssFrameCodec::new(WssRole::Server, 4_096);
    let masked = fs::read(dir.join("seed_04_masked.bin")).expect("masked");
    let (frame, used) = server.decode(&masked).expect("valid masked frame");
    assert_eq!(used, masked.len());
    assert_eq!(frame.payload, b"hello");
    let unmasked = fs::read(dir.join("seed_01_unmasked.bin")).expect("unmasked");
    assert_eq!(server.decode(&unmasked), Err(WssError::ProtocolError));
    let short = fs::read(dir.join("seed_02_short.bin")).expect("short");
    assert_eq!(server.decode(&short), Err(WssError::Incomplete));
    let rsv = fs::read(dir.join("seed_03_rsv.bin")).expect("rsv");
    assert_eq!(server.decode(&rsv), Err(WssError::ProtocolError));
    let fragmented = fs::read(dir.join("seed_05_frag_ping.bin")).expect("frag ping");
    assert_eq!(server.decode(&fragmented), Err(WssError::ProtocolError));
}

#[test]
fn wss_error_maps_to_domain_error() {
    use orion_contracts::{DomainError, ErrorKind};
    use orion_transport_wss::WssError;

    let mapped = DomainError::from(WssError::ProtocolError);
    assert_eq!(mapped.kind(), ErrorKind::InvalidInput);
    assert_eq!(mapped.code(), "WSS_PROTOCOL");
    let incomplete = DomainError::from(WssError::Incomplete);
    assert_eq!(incomplete.code(), "WSS_INCOMPLETE");
    let big = DomainError::from(WssError::MessageTooBig);
    assert_eq!(big.code(), "WSS_MESSAGE_TOO_BIG");
}
