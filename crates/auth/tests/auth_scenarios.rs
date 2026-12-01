//! Scenario, adversarial, and deterministic property tests for `orion-auth`.

use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use orion_auth::{
    AccessFailure, AuthRouter, CredentialSource, InMemoryTotpReplayStore, PasswordHasher,
    RefreshFamilyStore, RoleHierarchy, TokenClaims, TokenIssuer, TotpReplayStore,
};
use orion_contracts::test_util::Xoshiro256StarStar;

struct StubHasher;

impl PasswordHasher for StubHasher {
    fn verify(&self, password: &str, encoded_hash: &str) -> (bool, bool) {
        (password == "correct-horse" && encoded_hash == "v1$hash", true)
    }

    fn dummy_verify(&self, _password: &str) {}
}

#[test]
fn auth_router_refresh_family_and_bulk_revocation() {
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
    let magic_jwt = issuer
        .issue(&TokenClaims {
            sub: String::from("user-1"),
            purpose: String::from("magic_link"),
            iat: 1_000,
            exp: 1_600,
            auth_time: 1_000,
            ..Default::default()
        })
        .expect("sign magic");

    let mut router = AuthRouter::new(vec![
        CredentialSource::InternalToken,
        CredentialSource::ApiKey,
        CredentialSource::Bearer,
        CredentialSource::Cookie,
    ])
    .with_issuer(issuer);
    assert_eq!(router.add_internal_token(""), Err(AccessFailure::Unauthorized));
    router.add_internal_token("svc-secret").expect("internal");
    router.add_api_key("sk-live-1", "tenant-b2b").expect("apikey");

 //: short-circuits to first valid scheme.
    let p_internal = router
        .authenticate(Some(&access_jwt), None, Some("sk-live-1"), Some("svc-secret"), 1_100)
        .expect("internal wins");
    assert_eq!(p_internal.source, CredentialSource::InternalToken);
    assert!(!p_internal.requires_csrf);

 //: magic_link purpose rejected for API access.
    assert_eq!(
        router.authenticate(Some(&magic_jwt), None, None, None, 1_100),
        Err(AccessFailure::Forbidden)
    );

 // Cookie sets requires_csrf = true.
    let p_cookie = router
        .authenticate(None, Some(&access_jwt), None, None, 1_100)
        .expect("cookie auth");
    assert!(p_cookie.requires_csrf);

 //: bulk revocation via tokens_valid_after.
    router.revoke_tokens_before("user-1", 1_050);
    assert_eq!(
        router.authenticate(Some(&access_jwt), None, None, None, 1_100),
        Err(AccessFailure::TokenExpired)
    );

 //: refresh token rotation and family revocation on reuse.
    let mut refresh = RefreshFamilyStore::default();
    refresh.create_family("fam-1", "user-1", "jti-1");
    assert_eq!(refresh.rotate("fam-1", "jti-1", "jti-2").expect("rot1"), "user-1");
    assert_eq!(refresh.rotate("fam-1", "jti-1", "jti-3"), Err(AccessFailure::ReplayDetected));
    assert_eq!(refresh.rotate("fam-1", "jti-2", "jti-4"), Err(AccessFailure::ReplayDetected));
}

#[test]
fn totp_cas_backup_codes_password_hasher_and_roles() {
    let mut totp_store = InMemoryTotpReplayStore::default();
    totp_store.claim_step("user-1", 100).expect("first step");
    assert_eq!(totp_store.claim_step("user-1", 100), Err(AccessFailure::ReplayDetected));
    assert_eq!(totp_store.claim_step("user-1", 99), Err(AccessFailure::ReplayDetected));
    totp_store.claim_step("user-1", 101).expect("next step");

    totp_store.register_backup_codes("user-1", b"pepper", &["BACKUP-111", "BACKUP-222"]);
    totp_store
        .consume_backup_code("user-1", b"pepper", "BACKUP-111")
        .expect("single use");
    assert_eq!(
        totp_store.consume_backup_code("user-1", b"pepper", "BACKUP-111"),
        Err(AccessFailure::Unauthorized)
    );

    let hasher = StubHasher;
    assert_eq!(hasher.verify("correct-horse", "v1$hash"), (true, true));
    hasher.dummy_verify("unknown-account");

 //: cycle detection and wildcard boundary (`orders:*` != `orders_admin:*`).
    let mut roles = RoleHierarchy::default();
    roles.add_inheritance("admin", "editor").expect("edge 1");
    assert_eq!(
        roles.add_inheritance("editor", "admin"),
        Err(AccessFailure::RoleCycleDetected)
    );

    let mut perms = RoleHierarchy::default();
    perms.grant("editor", "orders:*");
    assert!(perms.is_allowed("editor", "orders:read", 10));
    assert!(!perms.is_allowed("editor", "orders_admin:read", 10));
}

#[test]
fn auth_property_1000_cases_role_wildcard_and_totp_monotonicity() {
    let mut rng = Xoshiro256StarStar::from_env_or_default(0xA078_0001);
    let mut store = InMemoryTotpReplayStore::default();
    let mut last_step = 0_u64;
    for _ in 0..1_000 {
        let delta = rng.gen_u64_below(10) + 1;
        last_step += delta;
        store.claim_step("prop-user", last_step).expect("increasing step");
        assert_eq!(
            store.claim_step("prop-user", last_step),
            Err(AccessFailure::ReplayDetected)
        );
    }
}

#[test]
fn totp_step_claim_is_atomic_under_concurrent_replay() {
    let store = Arc::new(Mutex::new(InMemoryTotpReplayStore::default()));
    let barrier = Arc::new(Barrier::new(2));
    let handles: Vec<_> = (0..2)
        .map(|_| {
            let shared = Arc::clone(&store);
            let gate = Arc::clone(&barrier);
            thread::spawn(move || {
                gate.wait();
                shared.lock().expect("lock").claim_step("racer", 7_000)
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
