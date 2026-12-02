//! Deterministic property and frozen-corpus checks for bounded gzip compression.

use std::fs;
use std::path::Path;

use orion_codec::{
    CodecError, GzipStreamDecoder, fuzz_parse_gzip, gzip_compress, gzip_decompress_bounded,
};
use orion_contracts::test_util::Xoshiro256StarStar;

fn next_u64(source: &mut Xoshiro256StarStar) -> u64 {
    let mut bytes = [0_u8; 8];
    source.fill_bytes_le(&mut bytes);
    u64::from_le_bytes(bytes)
}

#[test]
fn gzip_roundtrip_and_absolute_cap_hold_for_one_thousand_cases() {
    let mut source = Xoshiro256StarStar::from_seed(0x5eed_9210);
    for case in 0..1_000_u64 {
        let size = usize::try_from(next_u64(&mut source) % 1_024).unwrap_or(0);
        let fill = u8::try_from(next_u64(&mut source) % 256).unwrap_or(0);
        let plain = vec![fill; size];
        let compressed = gzip_compress(&plain);
        let cap = size.saturating_add(32);
        assert_eq!(
            gzip_decompress_bounded(&compressed, cap).expect("roundtrip"),
            plain,
            "case {case}"
        );
        if size > 0 {
            assert_eq!(
                gzip_decompress_bounded(&compressed, size - 1),
                Err(CodecError::DecompressionBomb),
                "case {case} must respect the absolute cap"
            );
        }
    }
}

#[test]
fn stream_decoder_enforces_expansion_ratio() {
    let plain = vec![b'a'; 8_192];
    let compressed = gzip_compress(&plain);
    let mut decoder = GzipStreamDecoder::new(1_000_000, 1);
    assert!(decoder.push(&compressed).is_ok());
    assert_eq!(
        decoder.finish(),
        Err(CodecError::DecompressionBomb),
        "ratio cap must reject highly compressible payloads"
    );
}

#[test]
fn frozen_gzip_corpus_is_rejected_in_full() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/gzip");
    for seed in [
        "seed_01_bad.bin",
        "seed_02_short.bin",
        "seed_03_corrupt.bin",
    ] {
        let bytes = fs::read(base.join(seed)).expect("seed bytes");
        fuzz_parse_gzip(&bytes);
        assert_eq!(
            gzip_decompress_bounded(&bytes, 1_024),
            Err(CodecError::DecompressionBomb),
            "{seed} must be rejected"
        );
    }
}
