//! Deterministic offline property tests for the sovereign PQ primitives.

use orion_pq::test_util::{Xoshiro256StarStar, seed_from_env, shrink};
use orion_pq::{X25519SecretKey, compress, dsa_ntt, slh_dsa};
fn next_byte(rng: &mut Xoshiro256StarStar) -> u8 {
    u8::try_from(rng.next_u64() & 0xff).unwrap_or(0)
}

#[test]
fn x25519_agreement_commutes_for_fixed_seeds() {
    let seed = seed_from_env(0x5eed_1234_5678_9abc);
    let mut rng = Xoshiro256StarStar::new(seed);
    for case in 0..128 {
        let alice = [next_byte(&mut rng); 32];
        let bob = [next_byte(&mut rng); 32];
        let a = X25519SecretKey::from_bytes(alice);
        let b = X25519SecretKey::from_bytes(bob);
        let left = a.agree(&b.public_key()).expect("non-zero");
        let right = b.agree(&a.public_key()).expect("non-zero");
        assert_eq!(left, right, "commutativity at case {case}");
    }
    assert_eq!(shrink(8), 4, "shrinker");
}

#[test]
fn dsa_ntt_roundtrips_deterministic_coefficients() {
    let mut rng = Xoshiro256StarStar::new(seed_from_env(0x1234_5678_9abc_def0));
    for _ in 0..16 {
        let mut coeffs = [0_i32; 256];
        for slot in &mut coeffs {
            *slot = i32::try_from(rng.next_u64() % u64::try_from(dsa_ntt::Q).unwrap_or(1)).unwrap_or(0);
        }
        assert_eq!(dsa_ntt::inv_ntt(&dsa_ntt::ntt(&coeffs)), coeffs, "roundtrip");
    }
}

#[test]
fn byte_encoding_roundtrips_all_widths() {
    let mut rng = Xoshiro256StarStar::new(seed_from_env(0xfeed_face_cafe_babe));
    for bits in [2_u32, 4, 10, 12] {
        let mut values = [0_i16; 256];
        let bound = (1_i32 << bits) - 1;
        for slot in &mut values {
            *slot = i16::try_from(rng.next_u64() % u64::try_from(bound + 1).unwrap_or(1)).unwrap_or(0);
        }
        let packed = compress::byte_encode(&values, bits);
        assert_eq!(compress::byte_decode(packed.as_slice(), bits), values, "bits {bits}");
    }
}

#[test]
#[expect(clippy::large_stack_arrays, reason = "fixed signature buffer in a property test")]
fn slh_verify_never_panics_on_random_signatures() {
    let mut rng = Xoshiro256StarStar::new(seed_from_env(0xabcd_ef01_2345_6789));
    let public = [0_u8; 32];
    let mut message = [0_u8; 1];
    let mut signature = [0_u8; slh_dsa::SlhDsaSha2_128f::SIGNATURE_LEN];
    for _ in 0..32 {
        message[0] = next_byte(&mut rng);
        for byte in &mut signature {
            *byte = next_byte(&mut rng);
        }
        let verdict = slh_dsa::SlhDsaSha2_128f::verify_signature(&public, &message, &signature);
        assert!(verdict.is_err(), "random signature must be rejected");
    }
}
