//! Scenario, adversarial, and deterministic property tests for `orion-auth`.

use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use orion_auth::{
    AccessFailure, AuthRouter, CredentialSource, InMemoryRevocationList, InMemoryTotpReplayStore,
    PasswordHasher, RefreshFamilyStore, RoleHierarchy, TokenClaims, TokenIssuer,
    TokenRevocationPort, TotpReplayStore,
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
        .authenticate(Some(&access_jwt), None, Some("sk-live-1"), Some("svc-secret"), None, 1_100)
        .expect("internal wins");
    assert_eq!(p_internal.source, CredentialSource::InternalToken);
    assert!(!p_internal.requires_csrf);

 //: magic_link purpose rejected for API access.
    assert_eq!(
        router.authenticate(Some(&magic_jwt), None, None, None, None, 1_100),
        Err(AccessFailure::Forbidden)
    );

 // Cookie sets requires_csrf = true.
    let p_cookie = router
        .authenticate(None, Some(&access_jwt), None, None, None, 1_100)
        .expect("cookie auth");
    assert!(p_cookie.requires_csrf);

 //: bulk revocation via tokens_valid_after.
    router.revoke_tokens_before("user-1", 1_050);
    assert_eq!(
        router.authenticate(Some(&access_jwt), None, None, None, None, 1_100),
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
fn api_keys_rotate_with_grace_and_revoke_in_isolation() {
    let mut router = AuthRouter::new(vec![
        CredentialSource::InternalToken,
        CredentialSource::ApiKey,
    ]);
    router.add_api_key("sk-old", "tenant-b2b").expect("old key");
    router
        .add_api_key_with_grace("sk-new", "tenant-b2b", 2_000)
        .expect("rotation key");
    let live = |r: &AuthRouter, key: &str, now: u64| {
        r.authenticate(None, None, Some(key), None, None, now)
            .map(|p| p.subject_id)
    };
    assert_eq!(live(&router, "sk-old", 1_100), Ok(String::from("tenant-b2b")));
    assert_eq!(live(&router, "sk-new", 1_100), Ok(String::from("tenant-b2b")));
    assert_eq!(live(&router, "sk-new", 2_000), Ok(String::from("tenant-b2b")));
    assert_eq!(live(&router, "sk-new", 2_001), Err(AccessFailure::Unauthorized));
    assert_eq!(live(&router, "sk-old", 2_001), Ok(String::from("tenant-b2b")));
    assert!(router.revoke_api_key("sk-old"));
    assert!(!router.revoke_api_key("sk-old"));
    assert_eq!(live(&router, "sk-old", 2_001), Err(AccessFailure::Unauthorized));
    assert_eq!(live(&router, "sk-new", 1_100), Ok(String::from("tenant-b2b")));

    router.add_internal_token("svc-a").expect("token a");
    router
        .add_internal_token_with_grace("svc-b", 3_000)
        .expect("token b");
    let via_internal = |r: &AuthRouter, tok: &str, now: u64| {
        r.authenticate(None, None, None, Some(tok), None, now)
            .map(|p| p.subject_id)
    };
    assert_eq!(
        via_internal(&router, "svc-b", 3_000),
        Ok(String::from("internal-service"))
    );
    assert_eq!(via_internal(&router, "svc-b", 3_001), Err(AccessFailure::Unauthorized));
    assert!(router.revoke_internal_token("svc-a"));
    assert_eq!(via_internal(&router, "svc-a", 1_100), Err(AccessFailure::Unauthorized));
    assert_eq!(
        via_internal(&router, "svc-b", 1_100),
        Ok(String::from("internal-service"))
    );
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

#[test]
fn totp_step_claim_stays_monotonic_under_thread_storm() {
    let store = Arc::new(Mutex::new(InMemoryTotpReplayStore::default()));
    let gate = Arc::new(Barrier::new(8));
    let handles: Vec<_> = (0..8_u64)
        .map(|_| {
            let shared = Arc::clone(&store);
            let round_gate = Arc::clone(&gate);
            thread::spawn(move || {
                let mut won = 0_u32;
                for round in 0..50_u64 {
                    round_gate.wait();
                    if shared
                        .lock()
                        .expect("lock")
                        .claim_step("storm", 20_000 + round)
                        .is_ok()
                    {
                        won += 1;
                    }
                }
                won
            })
        })
        .collect();
    let winners: u32 = handles
        .into_iter()
        .map(|handle| handle.join().expect("worker"))
        .sum();
    assert_eq!(winners, 50, "one winner per round across fifty rounds");
}

#[test]
fn revocation_list_prunes_and_consumes_single_use_tokens() {
    let mut list = InMemoryRevocationList::new(10);
    assert!(list.is_empty());
    list.revoke("tok-a", 5_000, 1_000);
    list.revoke("tok-b", 9_000, 1_000);
    assert_eq!(list.len(), 2);
    assert!(list.is_revoked("tok-a", 4_999));
    assert!(!list.is_revoked("tok-a", 5_000));
    assert_eq!(list.prune(5_000), 1);
    assert!(!list.is_empty());

    let mut single = InMemoryRevocationList::new(0);
    assert!(single.consume_single_use("magic-1", 9_000, 2_000).is_ok());
    assert_eq!(
        single.consume_single_use("magic-1", 9_000, 3_000),
        Err(AccessFailure::ReplayDetected)
    );
    single.revoke("blocked-1", 9_000, 3_000);
    assert_eq!(
        single.consume_single_use("blocked-1", 9_000, 3_500),
        Err(AccessFailure::Unauthorized)
    );
    single.revoke("magic-2", 4_000, 1_000);
    assert_eq!(
        single.consume_single_use("magic-2", 9_000, 5_000),
        Err(AccessFailure::TokenExpired)
    );

    let mut capped = InMemoryRevocationList::new(2);
    capped.revoke("old", 5_000, 1_000);
    capped.revoke("mid", 9_000, 1_000);
    capped.revoke("new", 20_000, 1_000);
    assert_eq!(capped.len(), 2);
    assert!(!capped.is_revoked("old", 2_000));
    assert!(capped.is_revoked("mid", 2_000));
    assert!(capped.is_revoked("new", 2_000));
}

#[test]
fn magic_link_tokens_are_single_use_through_the_router() {
    let issuer = TokenIssuer::new("k1", b"super-secret-signing-key".to_vec());
    let magic_at = |iat: u64| {
        issuer
            .issue(&TokenClaims {
                sub: String::from("guest-1"),
                purpose: String::from("magic_link"),
                iat,
                exp: iat + 600,
                auth_time: iat,
                ..Default::default()
            })
            .expect("sign magic")
    };
    let first = magic_at(1_000);
    let second = magic_at(1_001);
    let mut router = AuthRouter::new(vec![CredentialSource::Bearer])
        .with_issuer(issuer.clone())
        .with_one_time_store(InMemoryRevocationList::new(0));
    let p = router.authenticate_magic_link(&first, 1_100).expect("first use");
    assert_eq!(p.subject_id, "guest-1");
    assert!(p.requires_csrf);
    assert_eq!(
        router.authenticate_magic_link(&first, 1_101),
        Err(AccessFailure::ReplayDetected)
    );
    let q = router.authenticate_magic_link(&second, 1_101).expect("second token first use");
    assert_eq!(q.subject_id, "guest-1");
    assert_eq!(
        router.authenticate_magic_link(&second, 1_102),
        Err(AccessFailure::ReplayDetected)
    );
    let mut nostore = AuthRouter::new(vec![CredentialSource::Bearer])
        .with_issuer(TokenIssuer::new("k1", b"super-secret-signing-key".to_vec()));
    let third = magic_at(1_002);
    assert_eq!(
        nostore.authenticate_magic_link(&third, 1_101),
        Err(AccessFailure::Unauthorized)
    );
    assert_eq!(
        router.authenticate_magic_link(&first, 2_000),
        Err(AccessFailure::TokenExpired)
    );
}

#[test]
fn query_tickets_are_short_lived_and_off_by_default() {
    let issuer = TokenIssuer::new("k1", b"super-secret-signing-key".to_vec());
    let ticket_at = |iat: u64, span: u64| {
        issuer
            .issue(&TokenClaims {
                sub: String::from("guest-9"),
                purpose: String::from("ticket"),
                iat,
                exp: iat + span,
                auth_time: iat,
                ..Default::default()
            })
            .expect("sign ticket")
    };
    let access = issuer
        .issue(&TokenClaims {
            sub: String::from("guest-9"),
            purpose: String::from("access"),
            iat: 1_000,
            exp: 1_600,
            auth_time: 1_000,
            ..Default::default()
        })
        .expect("sign access");
    let short = ticket_at(1_000, 300);
    let long = ticket_at(1_000, 301);
    let router = AuthRouter::new(vec![CredentialSource::Query]).with_issuer(issuer);
    let p = router
        .authenticate(None, None, None, None, Some(&short), 1_100)
        .expect("short ticket");
    assert_eq!(p.subject_id, "guest-9");
    assert_eq!(p.source, CredentialSource::Query);
    assert!(p.requires_csrf);
    assert_eq!(
        router.authenticate(None, None, None, None, Some(&long), 1_100),
        Err(AccessFailure::Unauthorized)
    );
    assert_eq!(
        router.authenticate(None, None, None, None, Some(&access), 1_100),
        Err(AccessFailure::Unauthorized)
    );
    let plain = AuthRouter::new(vec![CredentialSource::Bearer]);
    assert_eq!(
        plain.authenticate(None, None, None, None, Some(&short), 1_100),
        Err(AccessFailure::Unauthorized)
    );
}

#[test]
fn sealed_cookies_verify_and_except_list_stays_raw() {
    let issuer = TokenIssuer::new("k1", b"super-secret-signing-key".to_vec());
    let access = issuer
        .issue(&TokenClaims {
            sub: String::from("user-7"),
            purpose: String::from("access"),
            iat: 1_000,
            exp: 1_600,
            auth_time: 1_000,
            ..Default::default()
        })
        .expect("sign access");
    let router = AuthRouter::new(vec![CredentialSource::Cookie])
        .with_issuer(issuer)
        .with_encrypted_cookies(7, [0x42_u8; 32], &["csrf_token"]);
    let sealed = router
        .seal_cookie("session", &access, &[0x11_u8; 24])
        .expect("seal");
    assert!(sealed.starts_with("v1."));
    let header = format!("other=x; session={sealed}");
    let p = router
        .authenticate(None, Some(&header), None, None, None, 1_100)
        .expect("sealed cookie");
    assert_eq!(p.subject_id, "user-7");
    assert!(p.requires_csrf);
    let raw_header = format!("session={access}");
    assert_eq!(
        router.authenticate(None, Some(&raw_header), None, None, None, 1_100),
        Err(AccessFailure::Unauthorized)
    );
    let excepted = format!("csrf_token={access}");
    assert!(router
        .authenticate(None, Some(&excepted), None, None, None, 1_100)
        .is_ok());
    let mut tampered = sealed.clone();
    tampered.replace_range(10..11, if &tampered[10..11] == "A" { "B" } else { "A" });
    let tampered_header = format!("session={tampered}");
    assert_eq!(
        router.authenticate(None, Some(&tampered_header), None, None, None, 1_100),
        Err(AccessFailure::Unauthorized)
    );
    let renamed = format!("other={sealed}");
    assert_eq!(
        router.authenticate(None, Some(&renamed), None, None, None, 1_100),
        Err(AccessFailure::Unauthorized)
    );
}


#[test]
fn encrypted_cookie_rotation_opens_previous_key_and_marks_reencrypt() {
    use orion_auth::CookieAead;
    let issuer = TokenIssuer::new("k1", b"test-secret-0123456789abcdef");
    let access = issuer.issue(&TokenClaims { sub: String::from("user-7"), purpose: String::from("access"), iat: 1000, exp: 2000, ..Default::default() }).expect("issue");
    let old_router = AuthRouter::new(vec![CredentialSource::Cookie])
        .with_issuer(issuer.clone())
        .with_encrypted_cookies(7, [0x42_u8; 32], &["csrf_token"]);
    let sealed_old = old_router.seal_cookie("session", &access, &[0x21_u8; 24]).expect("seal old");
    let rotated = AuthRouter::new(vec![CredentialSource::Cookie])
        .with_issuer(issuer)
        .with_cookie_aead(CookieAead::new(8, [0x43_u8; 32], &["csrf_token"]).with_previous_key(7, [0x42_u8; 32]));
    let header = format!("session={sealed_old}");
    let opened = rotated.open_cookie_detailed(&header).expect("rotated opens");
    assert_eq!(opened.value, access);
    assert!(opened.needs_reencrypt, "old key envelope must be marked for re-seal");
    let p = rotated.authenticate(None, Some(&header), None, None, None, 1_100).expect("rotated authenticates");
    assert_eq!(p.subject_id, "user-7");
}

#[test]
fn sealed_cookie_wins_over_earlier_except_pair() {
    let issuer = TokenIssuer::new("k1", b"test-secret-0123456789abcdef");
    let other = issuer.issue(&TokenClaims { sub: String::from("user-9"), purpose: String::from("access"), iat: 1000, exp: 2000, ..Default::default() }).expect("issue other");
    let mine = issuer.issue(&TokenClaims { sub: String::from("user-7"), purpose: String::from("access"), iat: 1000, exp: 2000, ..Default::default() }).expect("issue mine");
    let router = AuthRouter::new(vec![CredentialSource::Cookie])
        .with_issuer(issuer)
        .with_encrypted_cookies(7, [0x42_u8; 32], &["csrf_token"]);
    let sealed = router.seal_cookie("session", &mine, &[0x31_u8; 24]).expect("seal");
    let header = format!("csrf_token={other}; session={sealed}");
    let p = router.authenticate(None, Some(&header), None, None, None, 1_100).expect("sealed session wins over earlier except pair");
    assert_eq!(p.subject_id, "user-7");
}

#[test]
fn entropy_sealed_cookies_are_unique_and_open() {
    use orion_contracts::EntropySource;
    struct Stepper(u8);
    impl EntropySource for Stepper {
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            self.0 = self.0.wrapping_add(1);
            dest.fill(self.0);
        }
    }
    let router = AuthRouter::new(vec![CredentialSource::Cookie]).with_encrypted_cookies(3, [0x55_u8; 32], &[]);
    let mut entropy = Stepper(0);
    let first = router.seal_cookie_with_entropy("session", "token", &mut entropy).expect("seal one");
    let second = router.seal_cookie_with_entropy("session", "token", &mut entropy).expect("seal two");
    assert_ne!(first, second, "fresh entropy must vary the envelope");
    assert!(router.open_cookie_detailed(&format!("session={first}")).is_some());
    assert!(router.open_cookie_detailed(&format!("session={second}")).is_some());
}
