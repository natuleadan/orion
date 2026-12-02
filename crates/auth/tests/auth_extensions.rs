//! Behavioral extensions: claims, Basic, `ReBAC`, replay and redaction.

use orion_auth::{
    AccessFailure, AuthRouter, CredentialSource, InMemoryRelationAuthz, VolatileSessionStore,
    JwtReplay, RelationAuthzPort, TokenClaims, TokenIssuer, authenticate_basic_credentials,
    fuzz_parse_jwt, parse_basic_header,
};
use orion_crypto::ct_eq;

const SECRET: &[u8] = b"test-secret-0123456789abcdef";

fn claims() -> TokenClaims {
    TokenClaims {
        sub: String::from("user-1"),
        purpose: String::from("access"),
        iat: 1_000,
        exp: 2_000,
        auth_time: 1_000,
        ..Default::default()
    }
}

#[test]
fn issuer_audience_and_not_before_are_enforced() {
    let issuer = TokenIssuer::new("k1", SECRET)
        .with_expected_issuer("orion")
        .with_expected_audience("api");
    let mut good = claims();
    good.iss = Some(String::from("orion"));
    good.aud = Some(String::from("api"));
    good.nbf = Some(1_500);
    let token = issuer.issue(&good).expect("issue");
    assert_eq!(issuer.verify(&token, "access", 1_600).expect("verify").nbf, Some(1_500));
    assert_eq!(
        issuer.verify(&token, "access", 1_400),
        Err(AccessFailure::InvalidToken),
        "future nbf must be rejected"
    );

    let mut wrong_issuer = good.clone();
    wrong_issuer.iss = Some(String::from("other"));
    let token = issuer.issue(&wrong_issuer).expect("issue");
    assert_eq!(issuer.verify(&token, "access", 1_600), Err(AccessFailure::InvalidToken));

    let mut missing_audience = good;
    missing_audience.aud = None;
    let token = issuer.issue(&missing_audience).expect("issue");
    assert_eq!(issuer.verify(&token, "access", 1_600), Err(AccessFailure::InvalidToken));
}

#[test]
fn basic_header_accepts_unpadded_and_padded_vectors() {
    assert_eq!(
        parse_basic_header("Basic dXNlcjpwYXNz").expect("unpadded"),
        (String::from("user"), String::from("pass"))
    );
    assert_eq!(
        parse_basic_header("basic dXNlcjpwYXM=").expect("padded"),
        (String::from("user"), String::from("pas"))
    );
    assert!(parse_basic_header("Bearer dXNlcjpwYXNz").is_err());
    assert!(authenticate_basic_credentials(Some("Basic dXNlcjpwYXNz"), "user", "pass").is_ok());
    assert_eq!(
        authenticate_basic_credentials(Some("Basic dXNlcjpwYXNz"), "user", "other"),
        Err(AccessFailure::Unauthorized)
    );

    let router = AuthRouter::new(vec![CredentialSource::Basic]).with_basic_user("user", "pass");
    assert!(router.authenticate_basic(Some("Basic dXNlcjpwYXNz")).is_ok());
    assert_eq!(
        router.authenticate(None, None, None, None, None, 1_000),
        Err(AccessFailure::Unauthorized),
        "Basic in the order must remain an explicit no-op"
    );
}

#[test]
fn basic_uses_constant_time_comparison() {
    let source = include_str!("../src/basic.rs");
    let code: String = source
        .lines()
        .filter(|line| !line.trim_start().starts_with("///") && !line.trim_start().starts_with("//!"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(code.contains("ct_eq("), "credential comparison must use ct_eq");
    assert!(!code.contains("user =="), "no direct user comparison");
    assert!(!code.contains("password =="), "no direct password comparison");
    let bytes_ok = ct_eq(b"user", b"user");
    assert!(bytes_ok);
}

#[test]
fn relation_authorization_checks_batches_lists_and_cycles() {
    let mut authz = InMemoryRelationAuthz::new();
    authz.add_relation("alice", "reader", "doc-1");
    authz.add_parent("bob", "alice");
    assert!(authz.check_relation("bob", "reader", "doc-1").is_ok());
    let batch = authz.batch_check("bob", &["reader", "writer"], "doc-1");
    assert!(batch[0].is_ok());
    assert_eq!(batch[1], Err(AccessFailure::NotFound));
    assert_eq!(authz.list_objects("bob", "reader"), vec![String::from("doc-1")]);

    let mut cyclic = InMemoryRelationAuthz::new();
    cyclic.add_parent("a", "b");
    cyclic.add_parent("b", "a");
    assert_eq!(
        cyclic.check_relation("a", "reader", "doc-1"),
        Err(AccessFailure::RoleCycleDetected)
    );
}

#[test]
fn frozen_jwt_corpus_has_one_verified_and_four_rejected_seeds() {
    let mut verified = 0;
    let mut rejected = 0;
    for name in [
        "seed_01_alg_none.txt",
        "seed_02_jku.txt",
        "seed_03_malformed.txt",
        "seed_04_bad_b64.txt",
        "seed_05_valid.txt",
    ] {
        let bytes = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/jwt").join(name),
        )
        .expect("seed");
        match fuzz_parse_jwt(&bytes).expect("utf-8 seed") {
            JwtReplay::Verified => verified += 1,
            JwtReplay::Rejected => rejected += 1,
            _ => {}
        }
    }
    assert_eq!(verified, 1);
    assert_eq!(rejected, 4);
    assert_eq!(fuzz_parse_jwt(&[0xff]), None);
}

#[test]
fn issuer_debug_never_leaks_the_secret() {
    let issuer = TokenIssuer::new("k1", b"super-secret-signing-key".to_vec());
    let debug = format!("{issuer:?}");
    assert!(!debug.contains("super-secret"));
    assert!(debug.contains("[REDACTED]"));
}

#[test]
fn absolute_session_ttl_expires_even_while_idle_is_refreshed() {
    let mut store = VolatileSessionStore::new(100, 50);
    store.create("s1", "user-1", 0).expect("create");
    assert!(store.touch("s1", 40).is_ok(), "idle still valid at 40");
    assert_eq!(store.touch("s1", 60), Err(AccessFailure::TokenExpired));
}
