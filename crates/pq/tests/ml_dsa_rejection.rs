//! Rejection-loop coverage for ML-DSA-65 across many distinct digests.

use core::sync::atomic::Ordering;
use std::sync::Mutex;

use orion_pq::dsa_core::{FORCE_REJECT_ATTEMPTS, reset_sign_retries, sign_retries};
use orion_pq::fake::CounterEntropy;
use orion_pq::traits::PqSignature;
use orion_pq::MlDsa65;

static TEST_LOCK: Mutex<()> = Mutex::new(());

#[test]
#[ignore = "slow: ten thousand deterministic signatures"]
fn ten_thousand_messages_never_exhaust_signing() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut entropy = CounterEntropy::new(23);
    let mut secret = [0_u8; MlDsa65::SECRET_KEY_LEN];
    let mut public = [0_u8; MlDsa65::PUBLIC_KEY_LEN];
    MlDsa65::generate(&mut entropy, &mut secret, &mut public).expect("keygen");

    let mut signature = [0_u8; MlDsa65::SIGNATURE_LEN];
    let cases = if cfg!(debug_assertions) { 256_u32 } else { 10_000 };
    for case in 0_u32..cases {
        let message = case.to_le_bytes();
        MlDsa65::sign(&secret, &message, &mut signature).unwrap_or_else(|error| {
            panic!("signing failed at case {case}: {error:?}");
        });
        MlDsa65::verify(&public, &message, &signature).unwrap_or_else(|error| {
            panic!("verify failed at case {case}: {error:?}");
        });
    }
}

#[test]
fn forced_rejections_are_counted_and_signing_recovers() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut entropy = CounterEntropy::new(59);
    let mut secret = [0_u8; MlDsa65::SECRET_KEY_LEN];
    let mut public = [0_u8; MlDsa65::PUBLIC_KEY_LEN];
    MlDsa65::generate(&mut entropy, &mut secret, &mut public).expect("keygen");

    reset_sign_retries();
    FORCE_REJECT_ATTEMPTS.store(3, Ordering::SeqCst);
    let message = b"forced retry probe";
    let mut signature = [0_u8; MlDsa65::SIGNATURE_LEN];
    MlDsa65::sign(&secret, message, &mut signature).expect("sign after forced rejections");
    assert!(sign_retries() >= 3, "three rejections were observed");
    MlDsa65::verify(&public, message, &signature).expect("signature still verifies");
    reset_sign_retries();
}
