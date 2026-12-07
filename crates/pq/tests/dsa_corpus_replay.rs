//! Deterministic offline replay of the frozen decoder corpus.
//!
//! Each seed drives malformed signature and key inputs through the public
//! verification surface. No fuzzer runtime is needed: the same seeds feed
//! the `fuzz/` targets when they are built with a fuzzing toolchain.

use orion_pq::MlDsa65;
use orion_pq::error::PqError;

const SEEDS: &str = include_str!("corpus/dsa_decode/seeds.txt");

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn expand(seed: &str) -> [u8; 64] {
    let mut out = [0_u8; 64];
    let bytes = seed.as_bytes();
    for index in 0..64 {
        let high = hex_value(bytes[(2 * index) % bytes.len()]).unwrap_or(0);
        let low = hex_value(bytes[(2 * index + 1) % bytes.len()]).unwrap_or(0);
        out[index] = (high << 4) | low;
    }
    out
}

#[test]
fn frozen_seeds_never_panic_on_decode() {
    let public = [0_u8; MlDsa65::PUBLIC_KEY_LEN];
    let mut signature = [0_u8; MlDsa65::SIGNATURE_LEN];
    for seed in SEEDS.lines().filter(|line| !line.is_empty()) {
        let bytes = expand(seed);
        for (slot, byte) in signature.iter_mut().zip(bytes.iter().cycle()) {
            *slot = *byte;
        }
        let result = MlDsa65::verify_signature(&public, &bytes, &signature);
        assert!(matches!(result, Ok(()) | Err(PqError::InvalidSignature)), "verdict: {result:?}");

        let mut secret = [0_u8; MlDsa65::SECRET_KEY_LEN];
        for (slot, byte) in secret.iter_mut().zip(bytes.iter().cycle()) {
            *slot = *byte;
        }
        let mut output = [0_u8; MlDsa65::SIGNATURE_LEN];
        let signed = MlDsa65::sign_deterministic(&secret, &bytes, &mut output);
        assert!(signed.is_ok() || signed == Err(PqError::RandomnessExhausted), "sign: {signed:?}");
    }
}
