//! JWT issuance/verification tests: algorithms, headers, keyring, corpus, rotation.

use std::fs;
use std::path::Path;

use orion_auth::{
    AccessFailure, SignatureVerifier, TokenClaims, TokenIssuer, b64url_encode, fuzz_parse_jwt,
    require_recent_auth,
};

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
fn hostile_kid_charset_is_rejected_before_signature_comparison() {
    // Safe alphabet passes end to end.
    for valid in ["k1", "kid-1", "a.b_c-d", "ABCXYZ019"] {
        let issuer = TokenIssuer::new(valid, b"super-secret-signing-key".to_vec());
        let token = issuer
            .issue(&TokenClaims {
                sub: String::from("user-1"),
                purpose: String::from("access"),
                iat: 1_000,
                exp: 2_000,
                auth_time: 1_000,
                ..Default::default()
            })
            .expect("issue");
        issuer.verify(&token, "access", 1_500).expect("valid kid");
    }

    // Wiring: hostile kid with a VALID signature is still rejected.
    // Without the charset gate this verifies Ok (equality holds).
    let hostile = TokenIssuer::new(
        "kid/with/slash and space",
        b"super-secret-signing-key".to_vec(),
    );
    let hostile_token = hostile
        .issue(&TokenClaims {
            sub: String::from("user-1"),
            purpose: String::from("access"),
            iat: 1_000,
            exp: 2_000,
            auth_time: 1_000,
            ..Default::default()
        })
        .expect("issue");
    assert_eq!(
        hostile.verify(&hostile_token, "access", 1_500),
        Err(AccessFailure::SignatureMismatch)
    );

    // Crafted header with hostile kid never reaches the comparison.
    let forged = format!(
        "{}.{}.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        b64url_encode(br#"{"alg":"HS256","kid":"../../etc/passwd"}"#),
        b64url_encode(br#"{"sub":"admin","purpose":"access","exp":99999}"#)
    );
    assert_eq!(
        hostile.verify(&forged, "access", 1_500),
        Err(AccessFailure::SignatureMismatch)
    );
}

#[test]
fn grace_until_expires_prev_secret_via_clock() {
    use orion_contracts::test_util::SyntheticClock;
    use orion_contracts::Clock;
    let mut sig = SignatureVerifier::new(b"new-key".to_vec(), 300)
        .with_previous_secret(b"old-key".to_vec(), 1_200);
    // Sign with the old secret directly.
    let msg = b"1100:n-clock:body".to_vec();
    let old_mac = orion_crypto::hmac_sha256(b"old-key", &msg);
    let clock_inside = SyntheticClock::new(1_100_000);
    assert!(clock_inside.now_millis() > 0);
    let mut sig_inside = sig.clone();
    sig_inside
        .verify_with_clock(1_100, "n-clock", b"body", &old_mac, &clock_inside)
        .expect("prev secret valid inside grace");
    let clock_after = SyntheticClock::new(1_300_000);
    assert!(sig
        .verify_with_clock(1_100, "n-clock-2", b"body", &old_mac, &clock_after)
        .is_err());
}

#[test]
fn signature_verifier_consumes_keyring_with_grace() {
    use orion_crypto::KeyRing;
    let mut ring = KeyRing::new(1, [0x11u8; 32]);
    ring.insert(2, [0x22u8; 32], 1_200_000).expect("insert");
    let mut sig = SignatureVerifier::new(vec![0x99u8; 32], 300);
    let msg = |ts: u64, n: &str| {
        let mut m = format!("{ts}:{n}:").into_bytes();
        m.extend_from_slice(b"body");
        m
    };
    let mac_new = orion_crypto::hmac_sha256(&[0x11u8; 32], &msg(1_000, "k1"));
    sig.verify_with_keyring(1, 1_000, "k1", b"body", &mac_new, 1_000, &ring)
        .expect("active key verifies");
    let mac_prev = orion_crypto::hmac_sha256(&[0x22u8; 32], &msg(1_100, "k2"));
    let mut sig2 = SignatureVerifier::new(vec![0x99u8; 32], 300);
    sig2
        .verify_with_keyring(2, 1_100, "k2", b"body", &mac_prev, 1_100, &ring)
        .expect("grace key verifies");
    let mut sig3 = SignatureVerifier::new(vec![0x99u8; 32], 300);
    assert!(sig3.verify_with_keyring(2, 1_100, "k3", b"body", &mac_prev, 1_300, &ring).is_err());
    let mut sig4 = SignatureVerifier::new(vec![0x99u8; 32], 300);
    assert!(sig4.verify_with_keyring(9, 1_100, "k4", b"body", &mac_new, 1_100, &ring).is_err());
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
fn jwt_hs384_hs512_roundtrip_and_cross_alg_rejection() {
    let issuer = TokenIssuer::new("k1", b"super-secret-signing-key".to_vec());
    let claims = || TokenClaims {
        sub: String::from("user-1"),
        purpose: String::from("access"),
        iat: 1_000,
        exp: 2_000,
        auth_time: 1_000,
        ..Default::default()
    };
    let t384 = issuer.issue_hs384(&claims()).expect("hs384");
    assert!(issuer.verify_hs384(&t384, "access", 1_100).is_ok());
    assert_eq!(
        issuer.verify(&t384, "access", 1_100),
        Err(AccessFailure::TokenAlgorithmRejected)
    );
    assert_eq!(
        issuer.verify_hs512(&t384, "access", 1_100),
        Err(AccessFailure::TokenAlgorithmRejected)
    );
    let t512 = issuer.issue_hs512(&claims()).expect("hs512");
    assert!(issuer.verify_hs512(&t512, "access", 1_100).is_ok());
    assert_eq!(
        issuer.verify(&t512, "access", 1_100),
        Err(AccessFailure::TokenAlgorithmRejected)
    );
    assert_eq!(
        issuer.verify_hs384(&t512, "access", 1_100),
        Err(AccessFailure::TokenAlgorithmRejected)
    );
    assert_eq!(
        issuer.issue_with_alg(&claims(), "HS999"),
        Err(AccessFailure::TokenAlgorithmRejected)
    );
    assert_eq!(
        issuer.verify_with_alg(&t384, "access", 1_100, "HS999"),
        Err(AccessFailure::TokenAlgorithmRejected)
    );
    let sig_part = t512.rsplit('.').next().unwrap_or("");
    let mut forged = String::from(sig_part);
    forged.replace_range(
        0..1,
        if sig_part.starts_with('A') {
            "B"
        } else {
            "A"
        },
    );
    let bad = format!(
        "{}.{}.{}",
        t512.split('.').next().unwrap_or(""),
        t512.split('.').nth(1).unwrap_or(""),
        forged
    );
    assert_eq!(
        issuer.verify_hs512(&bad, "access", 1_100),
        Err(AccessFailure::SignatureMismatch)
    );
}

#[test]
fn keyring_rejects_stale_before_resolution_and_unknown_after() {
    use orion_crypto::KeyRing;
    let ring = KeyRing::new(1, [0x11u8; 32]);
    let mut stale = SignatureVerifier::new(vec![0x99u8; 32], 300);
    assert_eq!(
        stale.verify_with_keyring(9, 100, "s1", b"body", b"bad-sig", 1_000, &ring),
        Err(AccessFailure::TokenExpired)
    );
    let mut unknown = SignatureVerifier::new(vec![0x99u8; 32], 300);
    assert_eq!(
        unknown.verify_with_keyring(9, 1_000, "s2", b"body", b"bad-sig", 1_000, &ring),
        Err(AccessFailure::SignatureMismatch)
    );
    let mut replayed = SignatureVerifier::new(vec![0x99u8; 32], 300);
    let msg = |ts: u64, n: &str| {
        let mut m = format!("{ts}:{n}:").into_bytes();
        m.extend_from_slice(b"body");
        m
    };
    let mac = orion_crypto::hmac_sha256(&[0x11u8; 32], &msg(1_000, "s3"));
    replayed
        .verify_with_keyring(1, 1_000, "s3", b"body", &mac, 1_000, &ring)
        .expect("first use verifies");
    assert_eq!(
        replayed.verify_with_keyring(1, 1_000, "s3", b"body", &mac, 1_000, &ring),
        Err(AccessFailure::ReplayDetected)
    );
}

#[test]
fn token_issuer_rotation_grace_boundary_matches_exp_semantics() {
    let old_issuer = TokenIssuer::new("k1", b"old-secret".to_vec());
    let claims = TokenClaims {
        sub: String::from("rotate-user"),
        purpose: String::from("access"),
        iat: 1_000,
        exp: 5_000,
        auth_time: 1_000,
        ..Default::default()
    };
    let old_token = old_issuer.issue(&claims).expect("issue with previous secret");
    let rotated = TokenIssuer::new("k1", b"new-secret".to_vec()).with_previous_secret(b"old-secret".to_vec(), 2_000);
    assert!(
        rotated.verify(&old_token, "access", 1_999).is_ok(),
        "previous secret verifies strictly inside the grace window"
    );
    assert_eq!(
        rotated.verify(&old_token, "access", 2_000),
        Err(AccessFailure::SignatureMismatch),
        "at grace_until the previous secret stops verifying, like exp"
    );
    assert_eq!(
        rotated.verify(&old_token, "access", 2_001),
        Err(AccessFailure::SignatureMismatch),
        "after the grace window the previous secret is rejected"
    );
}
