//! ML-KEM-768 end-to-end proofs through the public API.

use orion_pq::fake::CounterEntropy;
use orion_pq::ml_kem::{Ciphertext, EncapsulationKey, MlKem768};
use orion_pq::traits::PqKem;

fn fixed_entropy(seed: u64) -> CounterEntropy {
    CounterEntropy::new(seed)
}

#[test]
fn round_trip_with_fixed_entropy() {
    let pair = MlKem768::generate_keypair(&mut fixed_entropy(7)).expect("generates");
    let (ciphertext, secret_a) =
        MlKem768::encapsulate_secret(&pair.encapsulation, &mut fixed_entropy(99)).expect("encapsulates");
    let secret_b = MlKem768::decapsulate_ciphertext(&pair.decapsulation, &ciphertext);
    let equal = secret_a.with_exposed(|left| secret_b.with_exposed(|right| left == right));
    assert!(equal, "shared secrets match");
    assert_eq!(pair.encapsulation.as_slice().len(), 1184, "ek length");
    assert_eq!(ciphertext.as_slice().len(), 1088, "ct length");
}

#[test]
fn tampered_ciphertext_gives_different_key() {
    let pair = MlKem768::generate_keypair(&mut fixed_entropy(7)).expect("generates");
    let (ciphertext, secret_a) =
        MlKem768::encapsulate_secret(&pair.encapsulation, &mut fixed_entropy(99)).expect("encapsulates");
    let mut tampered = *ciphertext.as_slice();
    tampered[42] ^= 1;
    let other = Ciphertext::from_slice(&tampered).expect("parses");
    let secret_b = MlKem768::decapsulate_ciphertext(&pair.decapsulation, &other);
    let equal = secret_a.with_exposed(|left| secret_b.with_exposed(|right| left == right));
    assert!(!equal, "implicit rejection diverges");
}

#[test]
fn rejects_malformed_inputs() {
    assert!(EncapsulationKey::from_slice(&[0_u8; 31]).is_err(), "short ek");
    assert!(Ciphertext::from_slice(&[0_u8; 31]).is_err(), "short ct");
    let short = [0_u8; 31];
    let mut full_ct = [0_u8; 1088];
    let mut full_ss = [0_u8; 32];
    let full_dk = [0_u8; 2400];
    let mut entropy = fixed_entropy(3);
    assert!(
        <MlKem768 as PqKem>::encapsulate(&short, &mut entropy, &mut full_ct, &mut full_ss).is_err(),
        "trait rejects short ek"
    );
    assert!(
        <MlKem768 as PqKem>::decapsulate(&full_dk, &short, &mut full_ss).is_err(),
        "trait rejects short ct"
    );
}

#[test]
fn plug_round_trip_through_trait_only() {
    let mut entropy = fixed_entropy(11);
    let mut decap = [0_u8; 2400];
    let mut encap = [0_u8; 1184];
    assert!(
        <MlKem768 as PqKem>::generate(&mut entropy, &mut decap, &mut encap).is_ok(),
        "generates"
    );
    let mut ciphertext = [0_u8; 1088];
    let mut shared_a = [0_u8; 32];
    assert!(
        <MlKem768 as PqKem>::encapsulate(&encap, &mut entropy, &mut ciphertext, &mut shared_a)
            .is_ok(),
        "encapsulates"
    );
    let mut shared_b = [0_u8; 32];
    assert!(
        <MlKem768 as PqKem>::decapsulate(&decap, &ciphertext, &mut shared_b).is_ok(),
        "decapsulates"
    );
    assert_eq!(shared_a, shared_b, "trait round-trip");
}
