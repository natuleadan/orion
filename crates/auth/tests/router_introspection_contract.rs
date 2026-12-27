//! Opaque bearer introspection precedence and fail-closed decisions on `AuthRouter`.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use orion_auth::{
    AccessFailure, AsymmetricBearerVerifier, AuthRouter, CredentialSource, Introspection,
    OAuthIntrospector, TokenClaims, TokenIssuer,
};

#[derive(Debug)]
struct FakeIntrospector {
    calls: AtomicUsize,
    answer: Result<Introspection, AccessFailure>,
}

impl OAuthIntrospector for FakeIntrospector {
    fn introspect(&self, _token: &str, now_ms: u64) -> Result<Introspection, AccessFailure> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        match &self.answer {
            Ok(answer) => Ok(Introspection {
                active: answer.active,
                sub: answer.sub.clone(),
                expires_at_ms: if answer.expires_at_ms == 0 { now_ms } else { answer.expires_at_ms },
            }),
            Err(error) => Err(error.clone()),
        }
    }
}

fn shared(fake: &Arc<FakeIntrospector>) -> Arc<dyn OAuthIntrospector> {
    let concrete: Arc<FakeIntrospector> = Arc::clone(fake);
    concrete
}

fn introspector(answer: Result<Introspection, AccessFailure>) -> Arc<FakeIntrospector> {
    Arc::new(FakeIntrospector {
        calls: AtomicUsize::new(0),
        answer,
    })
}

fn active(sub: &str, expires_at_ms: u64) -> Introspection {
    Introspection {
        active: true,
        sub: String::from(sub),
        expires_at_ms,
    }
}

#[test]
fn active_opaque_bearer_maps_to_bearer_principal_without_invented_claims() {
    let fake = introspector(Ok(active("opaque-user", 50_000)));
    let mut router = AuthRouter::new(vec![CredentialSource::Bearer])
        .with_introspector(shared(&fake));
    router.revoke_tokens_before("opaque-user", u64::MAX);
    let principal = router
        .authenticate(Some("opaque-token"), None, None, None, None, 10)
        .expect("active opaque token");
    assert_eq!(principal.subject_id, "opaque-user");
    assert_eq!(principal.source, CredentialSource::Bearer);
    assert!(!principal.requires_csrf);
    assert_eq!(principal.roles, Vec::<String>::new());
    assert_eq!(principal.tenant_id, None);
    assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
    assert!(format!("{router:?}").contains("introspector_configured: true"));
}

#[test]
fn inactive_expired_empty_sub_and_transport_errors_fail_closed() {
    for answer in [
        Ok(Introspection { active: false, sub: String::from("u"), expires_at_ms: 50_000 }),
        Ok(active("u", 10_000)),
        Ok(active("", 50_000)),
        Err(AccessFailure::Unauthorized),
        Err(AccessFailure::TokenExpired),
    ] {
        let fake = introspector(answer);
        let router = AuthRouter::new(vec![CredentialSource::Bearer])
            .with_introspector(shared(&fake));
        assert_eq!(
            router.authenticate(Some("opaque"), None, None, None, None, 10),
            Err(AccessFailure::Unauthorized),
            "closed on every invalid introspection answer"
        );
        assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
    }
}

struct FakeAsymmetric {
    calls: AtomicUsize,
    allow: bool,
}

impl AsymmetricBearerVerifier for FakeAsymmetric {
    fn verify_bearer(&self, _token: &str, _now_secs: u64) -> Result<TokenClaims, AccessFailure> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.allow {
            Ok(TokenClaims {
                sub: String::from("asym-user"),
                purpose: String::from("access"),
                ..Default::default()
            })
        } else {
            Err(AccessFailure::SignatureMismatch)
        }
    }
}

fn asym_token(alg: &str) -> String {
    let header = orion_auth::b64url_encode(format!("{{\"alg\":\"{alg}\",\"kid\":\"k1\"}}").as_bytes());
    let payload = orion_auth::b64url_encode(br#"{"sub":"x","purpose":"access"}"#);
    format!("{header}.{payload}.c2ln")
}

#[test]
fn jwt_shaped_tokens_never_fall_back_to_introspection() {
    let secret = b"precedence-secret-key-at-least-32b!";
    let issuer = TokenIssuer::new("k1", secret.to_vec());
    let fake = introspector(Ok(active("opaque-user", 50_000)));
    let router = AuthRouter::new(vec![CredentialSource::Bearer])
        .with_issuer(issuer.clone())
        .with_introspector(shared(&fake));
    let now = 1_000;
    let valid = issuer
        .issue(&TokenClaims {
            sub: String::from("jwt-user"),
            purpose: String::from("access"),
            iat: now,
            exp: now + 600,
            auth_time: now,
            ..Default::default()
        })
        .expect("jwt");
    assert_eq!(
        router.authenticate(Some(&valid), None, None, None, None, now).expect("jwt verified").subject_id,
        "jwt-user"
    );
    assert_eq!(fake.calls.load(Ordering::SeqCst), 0, "JWT does not hit introspector");

    let tampered = format!("{}x", &valid[..valid.len() - 1]);
    assert!(router.authenticate(Some(&tampered), None, None, None, None, now).is_err());
    assert_eq!(fake.calls.load(Ordering::SeqCst), 0, "signature failure does not fall back to introspection");

    let asymmetric = Arc::new(FakeAsymmetric { calls: AtomicUsize::new(0), allow: true });
    let router = AuthRouter::new(vec![CredentialSource::Bearer])
        .with_asymmetric_verifier(asymmetric)
        .with_introspector(shared(&fake));
    assert_eq!(
        router.authenticate(Some(&asym_token("RS256")), None, None, None, None, now).expect("asymmetric").subject_id,
        "asym-user"
    );
    assert_eq!(fake.calls.load(Ordering::SeqCst), 0, "asymmetric alg wins over introspection");

    let failing = Arc::new(FakeAsymmetric { calls: AtomicUsize::new(0), allow: false });
    let router = AuthRouter::new(vec![CredentialSource::Bearer])
        .with_asymmetric_verifier(failing)
        .with_introspector(shared(&fake));
    assert_eq!(
        router.authenticate(Some(&asym_token("RS256")), None, None, None, None, now),
        Err(AccessFailure::SignatureMismatch)
    );
    assert_eq!(fake.calls.load(Ordering::SeqCst), 0, "asymmetric failure does not fall back");
}
