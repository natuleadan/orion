//! Adversarial, property, and corpus replay tests for `orion-auth`.

use orion_auth::{
    AsymmetricSignatureVerifier, AccessFailure, AuthRouter, CookieFlags, CredentialSource,
    VolatileSessionStore, LoginLockout, MfaLockout, RoleHierarchy, SessionVaultPort, SignatureVerifier,
    TokenClaims,
    TokenIssuer, TotpVerifier, anti_oracle_guard, require_mfa_verified, validate_cookie_policy,
};

struct StubEd25519Verifier;

impl AsymmetricSignatureVerifier for StubEd25519Verifier {
    fn verify_asymmetric(
        &self,
        key_id: &str,
        payload: &[u8],
        signature: &[u8],
    ) -> Result<(), AccessFailure> {
        if key_id == "ed-1" && !payload.is_empty() && signature == b"valid-sig" {
            Ok(())
        } else {
            Err(AccessFailure::SignatureMismatch)
        }
    }
}

#[test]
fn m2m_signatures_asymmetric_port_sessions_cookies_totp_and_roles() {
    let mut sig = SignatureVerifier::new(b"new-key".to_vec(), 60)
        .with_previous_secret(b"old-key".to_vec(), 1_200);
    let mac = sig.sign(1_000, "n1", b"body");
    sig.verify(1_000, "n1", b"body", &mac, 1_010).expect("m2m ok");
    assert_eq!(
        sig.verify(1_000, "n1", b"body", &mac, 1_010),
        Err(AccessFailure::ReplayDetected)
    );

    let asym = StubEd25519Verifier;
    asym.verify_asymmetric("ed-1", b"msg", b"valid-sig")
        .expect("asymmetric port");
    assert_eq!(
        asym.verify_asymmetric("ed-1", b"msg", b"bad"),
        Err(AccessFailure::SignatureMismatch)
    );

    let mut sessions = VolatileSessionStore::new(300, 3_600);
    sessions.create("s1", "alice", 1_000).expect("create");
    assert_eq!(sessions.touch("s1", 1_100).expect("active").subject, "alice");
    sessions.rotate("s1", "s2", 1_150).expect("rotate");
    assert_eq!(sessions.touch("s1", 1_200), Err(AccessFailure::Unauthorized));
    assert_eq!(sessions.touch("s2", 1_500), Err(AccessFailure::TokenExpired));

    validate_cookie_policy(
        "__Host-sid",
        "/",
        CookieFlags {
            secure: true,
            http_only: true,
            has_domain: false,
        },
    )
    .expect("host cookie");
    assert_eq!(
        validate_cookie_policy(
            "__Host-sid",
            "/api",
            CookieFlags {
                secure: true,
                http_only: true,
                has_domain: false,
            },
        ),
        Err(AccessFailure::InvalidCookiePolicy)
    );

    let mut totp = TotpVerifier::new(b"12345678901234567890".to_vec()).expect("floor");
    let code = totp.code_for_step(1_000 / 30);
    totp.verify(code, 1_000).expect("totp first");
    assert_eq!(totp.verify(code, 1_005), Err(AccessFailure::ReplayDetected));

 // RFC 6238 Appendix B test vector (SHA-1, secret "12345678901234567890"):
 // T(59) uses counter 1 and must yield 94287082 (6-digit form 287082).
    let rfc_totp = TotpVerifier::new(b"12345678901234567890".to_vec()).expect("floor");
    assert_eq!(rfc_totp.code_for_step(1), 287_082);

    let mut roles = RoleHierarchy::new();
    roles.add_inheritance("admin", "editor").expect("edge");
    assert_eq!(
        roles.add_inheritance("editor", "admin"),
        Err(AccessFailure::RoleCycleDetected)
    );
    roles.grant("editor", "orders:*");
    assert!(roles.is_allowed("admin", "orders:read", 1_000));
    assert!(!roles.is_allowed("admin", "orders_admin:read", 1_000));
    roles.grant("editor", "recurso*");
    assert!(roles.is_allowed("admin", "recurso:read", 1_000));
    assert!(!roles.is_allowed("admin", "recurso_admin:read", 1_000));
    roles.set_pending_until("admin", 2_000);
    assert!(!roles.is_allowed("admin", "orders:read", 1_000));
    roles.grant("auditor", "audit:read");
    roles.set_expires_at("auditor", 1_500);
    assert!(roles.is_allowed("auditor", "audit:read", 1_000));
    assert!(!roles.is_allowed("auditor", "audit:read", 2_000));
    assert_eq!(anti_oracle_guard::<u8>(None), Err(AccessFailure::NotFound));
}

#[test]
fn session_store_upsert_flash_read_and_lru_eviction() {
    let mut sessions = VolatileSessionStore::new(300, 3_600)
        .with_max_sessions_per_subject(2);
    sessions.create("s1", "alice", 1_000).expect("create");
    sessions.create("s2", "alice", 1_010).expect("create");
    assert_eq!(sessions.touch("s1", 1_020).expect("s1 active").subject, "alice");
    sessions.create("s3", "alice", 1_030).expect("create");
    assert_eq!(sessions.touch("s2", 1_040), Err(AccessFailure::Unauthorized));

    sessions.save("s3", "bob", 1_050).expect("save");
    assert_eq!(sessions.touch("s3", 1_060).expect("upsert").subject, "bob");
    let flashed = SessionVaultPort::remove(&mut sessions, "s3").expect("flash read");
    assert_eq!(flashed.subject, "bob");
    assert_eq!(SessionVaultPort::remove(&mut sessions, "s3"), None);
}

#[test]
fn session_store_global_cap_size_budget_and_clock_source() {
    let mut sessions = VolatileSessionStore::new(300, 3_600).with_max_entries(2);
    sessions.create("s1", "alice", 1_000).expect("create");
    sessions.create("s2", "bob", 1_010).expect("create");
    assert!(sessions.touch("s1", 1_020).is_ok());
    sessions.create("s3", "carol", 1_030).expect("create");
    assert!(sessions.touch("s1", 1_040).is_ok());
    assert_eq!(sessions.touch("s2", 1_040), Err(AccessFailure::Unauthorized));
    assert!(sessions.touch("s3", 1_040).is_ok());

    let mut budgeted = VolatileSessionStore::new(300, 3_600).with_max_record_bytes(20);
    assert_eq!(budgeted.create("s1", "amy", 1_000), Ok(()));
    assert_eq!(
        budgeted.create("s2", "a-very-long-subject-name", 1_000),
        Err(AccessFailure::InvalidInput)
    );
    assert_eq!(
        SessionVaultPort::save(&mut budgeted, "s3", "another-long-subject", 1_000),
        Err(AccessFailure::InvalidInput)
    );

    let mut clocked = VolatileSessionStore::new(300, 3_600).with_clock_source(|| 2_000_000);
    assert_eq!(clocked.clock_secs(), Some(2_000));
    clocked.create_now("s1", "amy").expect("clocked create");
    let renewed = clocked.touch_now("s1").expect("clocked touch");
    assert_eq!(renewed.subject, "amy");
    assert_eq!(renewed.idle_expires_at, 2_300);
    assert_eq!(renewed.abs_expires_at, 5_600);
    clocked.save_now("s2", "bob").expect("clocked save");
    assert!(clocked.touch_now("s2").is_ok());
    let mut plain = VolatileSessionStore::new(300, 3_600);
    assert_eq!(plain.create_now("s1", "amy"), Err(AccessFailure::InvalidInput));
    assert_eq!(plain.touch_now("s1"), Err(AccessFailure::InvalidInput));
    assert_eq!(plain.save_now("s1", "amy"), Err(AccessFailure::InvalidInput));
}

#[test]
fn totp_entropy_floor_and_mfa_lockout_decay() {
    assert_eq!(
        TotpVerifier::new(b"fifteen-bytes!!".to_vec()).map(|_| ()),
        Err(AccessFailure::Unauthorized)
    );
    assert!(TotpVerifier::new(b"sixteen-bytes!!!".to_vec()).is_ok());

    let mut guard = MfaLockout::new(3, 60_000, 60_000);
    assert!(guard.check("user-1", 0).is_ok());
    guard.record_failure("user-1", 0);
    guard.record_failure("user-1", 1_000);
    assert!(guard.check("user-1", 2_000).is_ok());
    guard.record_failure("user-1", 3_000);
    assert_eq!(guard.check("user-1", 3_001), Err(AccessFailure::AccountLocked));
    assert_eq!(guard.check("user-1", 62_999), Err(AccessFailure::AccountLocked));
    assert!(guard.check("user-1", 63_000).is_ok());
    guard.record_failure("user-1", 200_000);
    guard.record_success("user-1");
    guard.record_failure("user-1", 201_000);
    assert!(guard.check("user-1", 202_000).is_ok());

    let mut totp = TotpVerifier::new(b"12345678901234567890".to_vec()).expect("floor");
    let mut wired = MfaLockout::new(2, 60_000, 60_000);
    let good = totp.code_for_step(1_000 / 30);
    assert!(wired.check("user-2", 0).is_ok());
    assert_eq!(
        totp.verify_for_subject(good + 1, 1_000, "user-2", &mut wired, 0),
        Err(AccessFailure::Unauthorized)
    );
    assert_eq!(
        totp.verify_for_subject(good + 2, 1_000, "user-2", &mut wired, 1_000),
        Err(AccessFailure::Unauthorized)
    );
    assert_eq!(
        totp.verify_for_subject(good, 1_000, "user-2", &mut wired, 2_000),
        Err(AccessFailure::AccountLocked)
    );
    let mut fresh = TotpVerifier::new(b"12345678901234567890".to_vec()).expect("floor");
    let mut reset = MfaLockout::new(2, 60_000, 60_000);
    let code = fresh.code_for_step(1_000 / 30);
    assert!(fresh.verify_for_subject(code, 1_000, "user-3", &mut reset, 0).is_ok());
    assert!(reset.check("user-3", 61_000).is_ok());
    assert_eq!(
        fresh.verify_for_subject(code + 1, 1_030, "user-3", &mut reset, 61_000),
        Err(AccessFailure::Unauthorized)
    );
    assert!(reset.check("user-3", 62_000).is_ok());
}

#[test]
fn login_lockout_alias_engages_expires_and_resets_on_success() {
    let mut login = LoginLockout::new(3, 60_000, 60_000);
    assert!(login.check("amy", 0).is_ok());
    login.record_failure("amy", 0);
    login.record_failure("amy", 1_000);
    assert!(login.check("amy", 2_000).is_ok(), "below threshold stays open");
    login.record_failure("amy", 2_000);
    assert_eq!(login.check("amy", 2_001), Err(AccessFailure::AccountLocked));
    assert!(login.check("bob", 3_000).is_ok(), "locks are per subject: bob stays open");
    login.record_failure("amy", 30_000);
    assert_eq!(
        login.check("amy", 62_000),
        Err(AccessFailure::AccountLocked),
        "a failure recorded while locked re-arms the lock from that instant"
    );
    assert!(login.check("amy", 90_000).is_ok(), "re-armed lock expires at its new deadline");

    login.record_failure("amy", 100_000);
    login.record_failure("amy", 101_000);
    login.record_success("amy");
    login.record_failure("amy", 102_000);
    assert!(login.check("amy", 103_000).is_ok(), "success restarted the failure budget");
}

#[test]
fn mfa_step_up_requires_fresh_mfa_purpose() {
    let fresh_mfa = TokenClaims {
        sub: String::from("user-1"),
        purpose: String::from("mfa"),
        iat: 1_000,
        exp: 2_000,
        auth_time: 1_000,
        ..Default::default()
    };
    assert!(require_mfa_verified(&fresh_mfa, 1_100, 300).is_ok());

    let stale_mfa = TokenClaims { auth_time: 500, ..fresh_mfa.clone() };
    assert_eq!(
        require_mfa_verified(&stale_mfa, 1_100, 300),
        Err(AccessFailure::RecentAuthRequired)
    );

    let access = TokenClaims { purpose: String::from("access"), ..fresh_mfa };
    assert_eq!(
        require_mfa_verified(&access, 1_100, 300),
        Err(AccessFailure::Forbidden)
    );
}

#[test]
fn mfa_step_up_guard_binds_subject_and_fails_closed() {
    let issuer = TokenIssuer::new("k1", b"super-secret-signing-key".to_vec());
    let mut router = AuthRouter::new(vec![CredentialSource::Bearer]).with_issuer(issuer.clone());
    let claims = TokenClaims {
        sub: String::from("user-1"),
        purpose: String::from("mfa"),
        iat: 500,
        exp: 2_000,
        auth_time: 1_000,
        ..Default::default()
    };
    let fresh = issuer.issue(&claims).expect("step-up token");
    assert!(router
        .require_mfa_step_up(Some(&fresh), "user-1", 1_100, 300)
        .is_ok());
    assert_eq!(
        router.require_mfa_step_up(Some(&fresh), "user-1", 1_600, 300),
        Err(AccessFailure::RecentAuthRequired)
    );
    assert_eq!(
        router.require_mfa_step_up(Some(&fresh), "other", 1_100, 300),
        Err(AccessFailure::Forbidden)
    );
    assert_eq!(
        router.require_mfa_step_up(None, "user-1", 1_100, 300),
        Err(AccessFailure::Forbidden)
    );
    let no_issuer = AuthRouter::new(vec![CredentialSource::Bearer]);
    assert_eq!(
        no_issuer.require_mfa_step_up(Some(&fresh), "user-1", 1_100, 300),
        Err(AccessFailure::Forbidden)
    );
    router.revoke_tokens_before("user-1", 600);
    assert_eq!(
        router.require_mfa_step_up(Some(&fresh), "user-1", 1_100, 300),
        Err(AccessFailure::TokenExpired)
    );
}

#[test]
fn unknown_subject_and_wrong_password_fail_identically() {
    // Anti-oracle at the router: an unknown account and a wrong
    // password for a known account produce the identical error.
    let router = AuthRouter::new(vec![CredentialSource::Basic]).with_basic_user("amy", "correct");

    let unknown = router.authenticate_basic(Some("Basic Z2hvc3Q6YW55"));
    let wrong = router.authenticate_basic(Some("Basic YW15Ondyb25n"));
    assert_eq!(unknown, Err(AccessFailure::Unauthorized), "unknown subject is unauthorized");
    assert_eq!(wrong, Err(AccessFailure::Unauthorized), "wrong password is unauthorized");
    assert_eq!(unknown, wrong, "responses are indistinguishable");

    // The correct credential still authenticates (no blanket denial).
    assert!(router.authenticate_basic(Some("Basic YW15OmNvcnJlY3Q=")).is_ok());
}
