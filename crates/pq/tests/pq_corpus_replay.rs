//! Deterministic offline replay of the frozen PQ decoder corpora.
//!
//! The same seeds feed the `fuzz/` targets when built with a fuzzing
//! toolchain. No fuzzer runtime or network access is needed here.

use orion_pq::ml_kem::MlKem768;
use orion_pq::slh_dsa::SlhDsaSha2_128f;
use orion_pq::traits::PqKem;
use orion_pq::x25519::{X25519PublicKey, X25519SecretKey};
use orion_pq::xwing::MlKem768XWing;

const MLKEM: &str = include_str!("corpus/mlkem_decap/seeds.txt");
const XWING: &str = include_str!("corpus/xwing_decap/seeds.txt");
const SLH: &str = include_str!("corpus/slh_verify/seeds.txt");
const X25519: &str = include_str!("corpus/x25519_exchange/seeds.txt");

fn hex(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        _ => 0,
    }
}

fn expand(seed: &str, len: usize) -> Vec<u8> {
    let bytes = seed.as_bytes();
    (0..len)
        .map(|index| {
            let high = hex(bytes[index % bytes.len()]);
            let low = hex(bytes[(index + 1) % bytes.len()]);
            (high << 4) | low
        })
        .collect()
}

#[test]
fn frozen_mlkem_seeds_never_panic() {
    let mut shared = [0_u8; 32];
    for seed in MLKEM.lines().filter(|line| !line.is_empty()) {
        let bytes = expand(seed, 2400 + 1088);
        let _ = <MlKem768 as PqKem>::decapsulate(&bytes[..2400], &bytes[2400..], &mut shared);
    }
}

#[test]
fn frozen_xwing_seeds_never_panic() {
    let mut shared = [0_u8; 32];
    for seed in XWING.lines().filter(|line| !line.is_empty()) {
        let bytes = expand(seed, 32 + 1120);
        let _ = <MlKem768XWing as PqKem>::decapsulate(&bytes[..32], &bytes[32..], &mut shared);
    }
}

#[test]
fn frozen_slh_seeds_never_panic() {
    let message = [0_u8; 1];
    for seed in SLH.lines().filter(|line| !line.is_empty()) {
        let bytes = expand(seed, 32 + SlhDsaSha2_128f::SIGNATURE_LEN);
        let _ = SlhDsaSha2_128f::verify_signature(&bytes[..32], &message, &bytes[32..]);
    }
}

#[test]
fn frozen_x25519_seeds_never_panic() {
    let fixed_secret = X25519SecretKey::from_bytes([0x42_u8; 32]);
    for seed in X25519.lines().filter(|line| !line.is_empty()) {
        let bytes = expand(seed, 64);
        let mut scalar = [0_u8; 32];
        let mut peer = [0_u8; 32];
        scalar.copy_from_slice(&bytes[..32]);
        peer.copy_from_slice(&bytes[32..64]);
        let secret = X25519SecretKey::from_bytes(scalar);
        let _ = secret.public_key();
        let _ = secret.agree(&X25519PublicKey::from_bytes(peer));
        let _ = fixed_secret.agree(&X25519PublicKey::from_bytes(scalar));
    }
}
