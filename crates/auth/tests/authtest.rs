//! Adversarial, property, and corpus replay tests for `orion-auth`.

use std::fs;
use std::path::Path;

use orion_auth::{
    AsymmetricSignatureVerifier, AccessFailure, CookieFlags, VolatileSessionStore, RoleHierarchy,
    SessionVaultPort, SignatureVerifier, TokenClaims, TokenIssuer, TotpVerifier, anti_oracle_guard,
    b64url_encode,
    fuzz_parse_jwt, require_recent_auth, validate_cookie_policy,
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
fn jwt_rejects_alg_none_jku_payload_tampering_purpose_confusion_and_recent_auth() {
    let issuer = TokenIssuer::new("k1", b"super-secret-signing-key".to_vec());
    let claims = TokenClaims {
        sub: String::from("user-1"),
        purpose: String::from("access"),
        iat: 1_000,
        exp: 2_000,
        auth_time: 1_000,
        ..Default::default()
    };
    let token = issuer.issue(&claims).expect("issue");
    let verified = issuer.verify(&token, "access", 1_500).expect("verify");
    assert_eq!(verified.sub, "user-1");

 // Purpose isolation
    assert_eq!(
        issuer.verify(&token, "refresh", 1_500),
        Err(AccessFailure::Forbidden)
    );

 // RequireRecentAuth
    require_recent_auth(&verified, 1_100, 300).expect("fresh auth");
    assert_eq!(
        require_recent_auth(&verified, 1_500, 300),
        Err(AccessFailure::RecentAuthRequired)
    );

 // alg:none rejected
    let alg_none = format!(
        "{}.{}.",
        b64url_encode(br#"{"alg":"none","kid":"k1"}"#),
        b64url_encode(br#"{"sub":"admin","purpose":"access","exp":99999}"#)
    );
    assert_eq!(
        issuer.verify(&alg_none, "access", 1_500),
        Err(AccessFailure::TokenAlgorithmRejected)
    );

 // jku header rejected
    let jku_hdr = format!(
        "{}.{}.sig",
        b64url_encode(br#"{"alg":"HS256","kid":"k1","jku":"https://evil.test/jwks.json"}"#),
        b64url_encode(br#"{"sub":"admin","purpose":"access","exp":99999}"#)
    );
    assert_eq!(
        issuer.verify(&jku_hdr, "access", 1_500),
        Err(AccessFailure::TokenAlgorithmRejected)
    );

 // x5u header rejected
    let x5u_hdr = format!(
        "{}.{}.sig",
        b64url_encode(br#"{"alg":"HS256","kid":"k1","x5u":"https://evil.test/cert.pem"}"#),
        b64url_encode(br#"{"sub":"admin","purpose":"access","exp":99999}"#)
    );
    assert_eq!(
        issuer.verify(&x5u_hdr, "access", 1_500),
        Err(AccessFailure::TokenAlgorithmRejected)
    );

 // Tampered payload with original signature rejected
    let mut parts: Vec<&str> = token.split('.').collect();
    let tampered_pay = b64url_encode(br#"{"sub":"admin","purpose":"access","exp":2000}"#);
    parts[1] = &tampered_pay;
    let tampered = parts.join(".");
    assert_eq!(
        issuer.verify(&tampered, "access", 1_500),
        Err(AccessFailure::SignatureMismatch)
    );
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
    sessions.create("s1", "alice", 1_000);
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

    let mut totp = TotpVerifier::new(b"12345678901234567890".to_vec());
    let code = totp.code_for_step(1_000 / 30);
    totp.verify(code, 1_000).expect("totp first");
    assert_eq!(totp.verify(code, 1_005), Err(AccessFailure::ReplayDetected));

 // RFC 6238 Appendix B test vector (SHA-1, secret "12345678901234567890"):
 // T(59) uses counter 1 and must yield 94287082 (6-digit form 287082).
    let rfc_totp = TotpVerifier::new(b"12345678901234567890".to_vec());
    assert_eq!(rfc_totp.code_for_step(1), 287_082);

    let mut roles = RoleHierarchy::new();
    roles.add_inheritance("admin", "editor").expect("edge");
    assert_eq!(
        roles.add_inheritance("editor", "admin"),
        Err(AccessFailure::RoleCycleDetected)
    );
    roles.grant("editor", "orders:*");
    assert!(roles.is_allowed("admin", "orders:read", 1_000));
    roles.set_pending_until("admin", 2_000);
    assert!(!roles.is_allowed("admin", "orders:read", 1_000));
    roles.grant("auditor", "audit:read");
    roles.set_expires_at("auditor", 1_500);
    assert!(roles.is_allowed("auditor", "audit:read", 1_000));
    assert!(!roles.is_allowed("auditor", "audit:read", 2_000));
    assert_eq!(anti_oracle_guard::<u8>(None), Err(AccessFailure::NotFound));
}

#[test]
fn replay_frozen_jwt_corpus_with_assertions() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/jwt");
    let mut count = 0_usize;
    let verifier = TokenIssuer::new("k1", b"test-secret-0123456789abcdef");
    let mut rejected = 0_usize;
    let mut accepted_count = 0_usize;
    for entry in fs::read_dir(&dir).expect("corpus/jwt").flatten() {
        if entry.path().is_file() {
            let bytes = fs::read(entry.path()).expect("seed");
            let outcome = fuzz_parse_jwt(&bytes).expect("utf-8 seed");
            match outcome {
                orion_auth::JwtReplay::Verified => accepted_count += 1,
                orion_auth::JwtReplay::Rejected => rejected += 1,
                _ => {}
            }
            if let Ok(tok) = core::str::from_utf8(&bytes) {
                let direct = verifier.verify(tok.trim(), "access", 1_000).is_ok();
                assert_eq!(
                    direct,
                    matches!(outcome, orion_auth::JwtReplay::Verified),
                    "replay must agree with the verifier"
                );
            }
            count += 1;
        }
    }
    assert!(count >= 5, "corpus/jwt must have at least 5 seeds");
    assert!(rejected >= 4, "hostile jwt seeds must be rejected");
    assert!(accepted_count >= 1, "the frozen corpus must include a valid token");
}

#[test]
fn embedded_jwk_and_unknown_crit_are_rejected() {
    let issuer = TokenIssuer::new("k1", b"secret");
    for header in [
        br#"{"alg":"HS256","kid":"k1","jwk":{"kty":"oct"}}"#.as_slice(),
        br#"{"alg":"HS256","kid":"k1","crit":["unknown"]}"#.as_slice(),
    ] {
        let token = format!(
            "{}.{}.sig",
            b64url_encode(header),
            b64url_encode(br#"{"sub":"admin","purpose":"access","exp":99999}"#)
        );
        assert_eq!(
            issuer.verify(&token, "access", 1_500),
            Err(AccessFailure::TokenAlgorithmRejected)
        );
    }
}

#[test]
fn session_store_upsert_flash_read_and_lru_eviction() {
    let mut sessions = VolatileSessionStore::new(300, 3_600)
        .with_max_sessions_per_subject(2);
    sessions.create("s1", "alice", 1_000);
    sessions.create("s2", "alice", 1_010);
    assert_eq!(sessions.touch("s1", 1_020).expect("s1 active").subject, "alice");
    sessions.create("s3", "alice", 1_030);
    assert_eq!(sessions.touch("s2", 1_040), Err(AccessFailure::Unauthorized));

    sessions.save("s3", "bob", 1_050);
    assert_eq!(sessions.touch("s3", 1_060).expect("upsert").subject, "bob");
    let flashed = SessionVaultPort::remove(&mut sessions, "s3").expect("flash read");
    assert_eq!(flashed.subject, "bob");
    assert_eq!(SessionVaultPort::remove(&mut sessions, "s3"), None);
}
