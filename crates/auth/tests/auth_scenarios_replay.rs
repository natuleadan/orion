//! Continued scenario battery: shared TOTP replay claims and revocation fallthrough.

use std::sync::{Arc, Barrier};
use std::thread;

use orion_auth::{
    AccessFailure, AuthRouter, CredentialSource, InMemoryTotpReplayStore, TokenClaims,
    TokenIssuer,
};

#[cfg(target_has_atomic = "64")]
#[test]
fn totp_shared_claim_is_atomic_without_external_lock() {
    let mut store = InMemoryTotpReplayStore::default();
    assert!(store.register_subject("racer", 0));
    let shared = Arc::new(store);
    let barrier = Arc::new(Barrier::new(2));
    let handles: Vec<_> = (0..2)
        .map(|_| {
            let claimant = Arc::clone(&shared);
            let gate = Arc::clone(&barrier);
            thread::spawn(move || {
                gate.wait();
                claimant.claim_step_shared("racer", 7_000)
            })
        })
        .collect();
    let outcomes: Vec<_> = handles
        .into_iter()
        .map(|handle| handle.join().expect("worker"))
        .collect();
    assert_eq!(outcomes.iter().filter(|result| result.is_ok()).count(), 1);
    assert_eq!(
        outcomes
            .iter()
            .filter(|result| matches!(result, Err(AccessFailure::ReplayDetected)))
            .count(),
        1
    );
}

#[cfg(target_has_atomic = "64")]
#[test]
fn register_subject_never_lowers_an_existing_step() {
    let mut store = InMemoryTotpReplayStore::default();
    assert!(store.register_subject("subject", 9_000));
    assert!(!store.register_subject("subject", 0));
    assert_eq!(store.claim_step_shared("subject", 8_000), Err(AccessFailure::ReplayDetected));
    assert_eq!(store.claim_step_shared("subject", 9_001), Ok(()));
}

#[test]
fn revoked_api_key_falls_through_to_bearer_and_unknown_keys_never_authenticate() {
    let issuer = TokenIssuer::new("kid-1", b"primary-signing-secret-32-bytes!");
    let access_jwt = issuer
        .issue(&TokenClaims {
            sub: String::from("user-1"),
            purpose: String::from("access"),
            iat: 1_000,
            exp: 1_600,
            auth_time: 1_000,
            ..Default::default()
        })
        .expect("sign access");
    let mut router = AuthRouter::new(vec![CredentialSource::ApiKey, CredentialSource::Bearer])
        .with_issuer(issuer);
    router.add_api_key("sk-live-1", "tenant-b2b").expect("apikey");
    assert!(router.revoke_api_key("sk-live-1"));

    let principal = router
        .authenticate(Some(&access_jwt), None, Some("sk-live-1"), None, None, 1_100)
        .expect("revoked key falls through to valid bearer");
    assert_eq!(principal.source, CredentialSource::Bearer);
    assert_eq!(principal.subject_id, "user-1");
    assert_eq!(
        router.authenticate(None, None, Some("sk-live-1"), None, None, 1_100),
        Err(AccessFailure::Unauthorized),
        "revoked key alone never authenticates"
    );
    assert_eq!(
        router.authenticate(None, None, Some("ak-unknown"), None, None, 1_100),
        Err(AccessFailure::Unauthorized),
        "unknown key never authenticates"
    );
    assert_eq!(
        router.authenticate(None, None, Some(""), None, None, 1_100),
        Err(AccessFailure::Unauthorized),
        "empty key is treated as absent"
    );
}

#[cfg(target_has_atomic = "64")]
#[test]
fn claim_step_shared_unknown_subject_fails_closed() {
    let store = InMemoryTotpReplayStore::default();
    assert_eq!(
        store.claim_step_shared("unknown", 1),
        Err(AccessFailure::Unauthorized)
    );
}
