//! Plug proof: native X25519 and fake providers share one socket.

use orion_pq::fake::{CounterEntropy, FakeHybrid, FakeKem, FakeSignature};
use orion_pq::traits::{EntropySource, PqHybrid, PqKem, PqSignature};
use orion_pq::{PqError, X25519SecretKey};

fn fill_via_socket(entropy: &mut dyn EntropySource, out: &mut [u8]) -> Result<(), PqError> {
    entropy.fill_bytes(out)
}

#[test]
fn kem_round_trip_through_trait_object_shape() {
    let mut entropy = CounterEntropy::new(42);
    let mut decap = [0_u8; FakeKem::DECAPSULATION_KEY_LEN];
    let mut encap = [0_u8; FakeKem::ENCAPSULATION_KEY_LEN];
    assert!(
        FakeKem::generate(&mut entropy, &mut decap, &mut encap).is_ok(),
        "generates"
    );
    let mut ciphertext = [0_u8; FakeKem::CIPHERTEXT_LEN];
    let mut shared_a = [0_u8; FakeKem::SHARED_SECRET_LEN];
    assert!(
        FakeKem::encapsulate(&encap, &mut entropy, &mut ciphertext, &mut shared_a).is_ok(),
        "encapsulates"
    );
    let mut shared_b = [0_u8; FakeKem::SHARED_SECRET_LEN];
    assert!(
        FakeKem::decapsulate(&decap, &ciphertext, &mut shared_b).is_ok(),
        "decapsulates"
    );
    assert_eq!(shared_a, shared_b, "kem round-trip");
}

#[test]
fn kem_rejects_bad_lengths_fail_closed() {
    let mut entropy = CounterEntropy::new(1);
    let mut short = [0_u8; 31];
    let mut full = [0_u8; FakeKem::ENCAPSULATION_KEY_LEN];
    assert!(
        FakeKem::generate(&mut entropy, &mut short, &mut full).is_err(),
        "short decap rejected"
    );
    let encap = [0_u8; FakeKem::ENCAPSULATION_KEY_LEN];
    let mut ciphertext = [0_u8; FakeKem::CIPHERTEXT_LEN];
    let mut shared = [0_u8; FakeKem::SHARED_SECRET_LEN];
    let mut tiny = [0_u8; 1];
    assert!(
        FakeKem::encapsulate(&encap, &mut entropy, &mut tiny, &mut shared).is_err(),
        "short ciphertext buffer rejected"
    );
    assert!(
        FakeKem::encapsulate(&encap, &mut entropy, &mut ciphertext, &mut tiny).is_err(),
        "short secret buffer rejected"
    );
}

#[test]
fn kem_rejects_all_zero_ciphertext() {
    let mut entropy = CounterEntropy::new(9);
    let mut decap = [0_u8; FakeKem::DECAPSULATION_KEY_LEN];
    let mut encap = [0_u8; FakeKem::ENCAPSULATION_KEY_LEN];
    assert!(
        FakeKem::generate(&mut entropy, &mut decap, &mut encap).is_ok(),
        "generates"
    );
    let zero = [0_u8; FakeKem::CIPHERTEXT_LEN];
    let mut shared = [0_u8; FakeKem::SHARED_SECRET_LEN];
    assert!(
        FakeKem::decapsulate(&decap, &zero, &mut shared).is_err(),
        "all-zero ciphertext rejected"
    );
}

#[test]
fn signature_round_trip_and_tamper_rejected() {
    let mut entropy = CounterEntropy::new(5);
    let mut secret = [0_u8; FakeSignature::SECRET_KEY_LEN];
    let mut public = [0_u8; FakeSignature::PUBLIC_KEY_LEN];
    assert!(
        FakeSignature::generate(&mut entropy, &mut secret, &mut public).is_ok(),
        "generates"
    );
    let message = b"orion hybrid transcript";
    let mut signature = [0_u8; FakeSignature::SIGNATURE_LEN];
    assert!(
        FakeSignature::sign(&secret, &message[..], &mut signature).is_ok(),
        "signs"
    );
    assert!(
        FakeSignature::verify(&public, &message[..], &signature).is_ok(),
        "verifies"
    );
    signature[7] ^= 0xff;
    assert!(
        FakeSignature::verify(&public, &message[..], &signature).is_err(),
        "tampered signature rejected"
    );
}

#[test]
fn classical_and_pqc_compose_through_hybrid_socket() {
    let alice = X25519SecretKey::from_bytes([0x11; 32]);
    let bob = X25519SecretKey::from_bytes([0x22; 32]);
    let classical = alice.agree(&bob.public_key()).expect("non-zero secret");
    let mut entropy = CounterEntropy::new(77);
    let mut decap = [0_u8; FakeKem::DECAPSULATION_KEY_LEN];
    let mut encap = [0_u8; FakeKem::ENCAPSULATION_KEY_LEN];
    assert!(
        FakeKem::generate(&mut entropy, &mut decap, &mut encap).is_ok(),
        "generates"
    );
    let mut ciphertext = [0_u8; FakeKem::CIPHERTEXT_LEN];
    let mut post_quantum = [0_u8; FakeKem::SHARED_SECRET_LEN];
    assert!(
        FakeKem::encapsulate(&encap, &mut entropy, &mut ciphertext, &mut post_quantum).is_ok(),
        "encapsulates"
    );
    let mut combined = [0_u8; FakeHybrid::COMBINED_LEN];
    assert!(
        FakeHybrid::combine(&classical, &post_quantum, &mut combined).is_ok(),
        "combines"
    );
    assert!(
        combined.iter().any(|byte| *byte != 0),
        "combined secret is non-trivial"
    );
    let mut probe = [0_u8; 8];
    assert!(fill_via_socket(&mut entropy, &mut probe).is_ok(), "socket is object-safe");
}
