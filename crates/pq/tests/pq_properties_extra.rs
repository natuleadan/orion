//! Deterministic offline properties for KEM, hybrid and signature primitives.

use orion_pq::fake::CounterEntropy;
use orion_pq::ml_kem::MlKem768;
use orion_pq::test_util::{Xoshiro256StarStar, seed_from_env};
use orion_pq::traits::PqSignature;
use orion_pq::xwing::MlKem768XWing;
use orion_pq::MlDsa65;

#[test]
fn mlkem_roundtrip_is_total_and_bound_to_ciphertext() {
    let mut rng = Xoshiro256StarStar::new(seed_from_env(0x6b45_6d31_0000_0001));
    for case in 0..32_u64 {
        let mut seed = [0_u8; 64];
        for byte in &mut seed {
            *byte = u8::try_from(rng.next_u64() & 0xff).unwrap_or(0);
        }
        let pair = MlKem768::generate_from_seed(&seed);
        let message = [u8::try_from(case & 0xff).unwrap_or(0); 32];
        let (ciphertext, sender) = MlKem768::encapsulate_deterministic(&pair.encapsulation, &message);
        let receiver = MlKem768::decapsulate_ciphertext(&pair.decapsulation, &ciphertext);
        sender.with_exposed(|left| {
            receiver.with_exposed(|right| {
                assert_eq!(left, right, "roundtrip at case {case}");
                assert_eq!(left.len(), 32, "shared secret length");
            });
        });

        let mut corrupted_bytes = *ciphertext.as_slice();
        corrupted_bytes[0] ^= 1;
        let corrupted = orion_pq::ml_kem::Ciphertext::from_slice(&corrupted_bytes).expect("ct");
        let rejected = MlKem768::decapsulate_ciphertext(&pair.decapsulation, &corrupted);
        sender.with_exposed(|left| {
            rejected.with_exposed(|right| {
                assert_ne!(left, right, "implicit rejection at case {case}");
            });
        });
    }
}

#[test]
fn xwing_roundtrip_separates_sessions() {
    let pair = MlKem768XWing::generate_from_seed(&[0x11_u8; 32]);
    let randomness = [7_u8; 64];
    let (ciphertext, sender) =
        MlKem768XWing::encapsulate_deterministic(&pair.encapsulation, &randomness).expect("encapsulate");
    let receiver = MlKem768XWing::decapsulate_ciphertext(&pair.decapsulation, &ciphertext)
        .expect("decapsulate");
    sender.with_exposed(|left| {
        receiver.with_exposed(|right| assert_eq!(left, right, "hybrid roundtrip"));
    });
    let other = MlKem768XWing::generate_from_seed(&[0x22_u8; 32]);
    assert_ne!(
        pair.encapsulation.as_slice(),
        other.encapsulation.as_slice(),
        "distinct sessions"
    );
}

#[test]
fn mldsa_signatures_roundtrip_across_message_sizes() {
    let mut entropy = CounterEntropy::new(0x006d_6c64_7361);
    let mut secret = [0_u8; MlDsa65::SECRET_KEY_LEN];
    let mut public = [0_u8; MlDsa65::PUBLIC_KEY_LEN];
    MlDsa65::generate(&mut entropy, &mut secret, &mut public).expect("keygen");
    for size in [0_usize, 1, 31, 1024, 8192, 65_536] {
        let message = vec![u8::try_from(size & 0xff).unwrap_or(0); size];
        let mut signature = vec![0_u8; MlDsa65::SIGNATURE_LEN];
        MlDsa65::sign_deterministic(&secret, &message, &mut signature).expect("sign");
        MlDsa65::verify_signature(&public, &message, &signature)
            .unwrap_or_else(|error| panic!("verify failed at size {size}: {error:?}"));
        signature[0] ^= 1;
        assert!(
            MlDsa65::verify_signature(&public, &message, &signature).is_err(),
            "modified signature at size {size}"
        );
    }
}

#[test]
fn secret_debug_output_is_redacted() {
    let pair = MlKem768::generate_from_seed(&[0xa5_u8; 64]);
    let (ciphertext, secret) = MlKem768::encapsulate_deterministic(&pair.encapsulation, &[9_u8; 32]);
    let _ = ciphertext;
    let decapsulation = format!("{:?}", pair.decapsulation);
    let shared = format!("{secret:?}");
    assert!(decapsulation.contains("REDACTED"), "decapsulation key redacted");
    assert!(shared.contains("REDACTED"), "shared secret redacted");
    assert!(!decapsulation.contains("a5a5a5"), "no raw key bytes in Debug");
}
