//! Port tests: JWKS resolution, caching introspection, peer binding.

use orion_auth::{
    AccessFailure, AuthRouter, CachingIntrospector, CredentialSource, Introspection, JwksProvider,
    OAuthIntrospector, StaticJwks,
};
use orion_contracts::PeerCredentials;

#[derive(Debug)]
struct Counting;
impl OAuthIntrospector for Counting {
    fn introspect(&self, token: &str, now_ms: u64) -> Result<Introspection, AccessFailure> {
        match token {
            t if t.starts_with("good") => Ok(Introspection {
                active: true,
                sub: String::from("user-1"),
                expires_at_ms: now_ms + 1_000,
            }),
            "bad" => Ok(Introspection {
                active: false,
                sub: String::new(),
                expires_at_ms: now_ms,
            }),
            _ => Err(AccessFailure::Unauthorized),
        }
    }
}

#[test]
fn jwks_resolves_and_caching_introspector_caches_actives_only() {
    let mut jwks = StaticJwks::new();
    jwks.insert("k1", vec![0xAA_u8; 32], 9_000);
    assert_eq!(jwks.key_for("k1", 1_000).expect("key"), vec![0xAA_u8; 32]);
    assert_eq!(jwks.key_for("unknown", 1_000), Err(AccessFailure::Unauthorized));
    assert_eq!(jwks.key_for("k1", 9_000), Err(AccessFailure::Unauthorized));
    assert!(jwks.remove("k1"));
    assert!(!jwks.remove("k1"));
    assert_eq!(jwks.key_for("k1", 1_000), Err(AccessFailure::Unauthorized));

    let mut caching = CachingIntrospector::new(Counting, 10);
    assert!(caching.is_empty());
    let first = caching.introspect("good", 0).expect("live");
    assert!(first.active);
    assert_eq!(caching.len(), 1);
    let second = caching.introspect("good", 500).expect("cached");
    assert_eq!(first, second);
    assert_eq!(second.expires_at_ms, 1_000);
    let renewed = caching.introspect("good", 1_500).expect("re-delegated");
    assert!(renewed.active);
    assert_eq!(renewed.expires_at_ms, 2_500);
    assert!(!caching.introspect("bad", 1_600).expect("inactive").active);
    assert!(!caching.introspect("bad", 1_700).expect("inactive again").active);
    assert_eq!(caching.len(), 1);
    caching.revoke("good");
    assert!(caching.is_empty());
    assert!(caching.introspect("good", 1_800).expect("post-revoke").active);
    assert_eq!(caching.introspect("boom", 1_800), Err(AccessFailure::Unauthorized));

    let mut capped = CachingIntrospector::new(Counting, 2);
    assert!(capped.introspect("good-a", 0).expect("a").active);
    assert!(capped.introspect("good-b", 100).expect("b").active);
    assert_eq!(capped.len(), 2);
    assert!(capped.introspect("good-c", 200).expect("c").active);
    assert_eq!(capped.len(), 2);
    let revived = capped.introspect("good-a", 300).expect("evicted-a");
    assert_eq!(revived.expires_at_ms, 1_300);
    let kept = capped.introspect("good-c", 300).expect("kept-c");
    assert_eq!(kept.expires_at_ms, 1_200);
}

#[test]
fn peer_binding_accepts_only_the_pinned_identity() {
    let bound = AuthRouter::new(vec![CredentialSource::Bearer]).with_expected_peer(PeerCredentials {
        uid: 1_000,
        gid: 1_000,
        pid: None,
    });
    assert!(bound
        .check_peer(&PeerCredentials { uid: 1_000, gid: 1_000, pid: None })
        .is_ok());
    assert_eq!(
        bound.check_peer(&PeerCredentials { uid: 0, gid: 1_000, pid: None }),
        Err(AccessFailure::Unauthorized)
    );
    assert_eq!(
        bound.check_peer(&PeerCredentials { uid: 1_000, gid: 0, pid: None }),
        Err(AccessFailure::Unauthorized)
    );
    assert_eq!(
        bound.check_peer(&PeerCredentials { uid: 1_000, gid: 1_000, pid: Some(7) }),
        Err(AccessFailure::Unauthorized)
    );
    let open = AuthRouter::new(vec![CredentialSource::Bearer]);
    assert_eq!(
        open.check_peer(&PeerCredentials { uid: 1_000, gid: 1_000, pid: None }),
        Err(AccessFailure::Unauthorized)
    );
}

#[test]
fn secrets_are_digest_indexed_and_never_retained_raw() {
    let token = "good-live-bearer-token-0123456789";
    let mut caching = CachingIntrospector::new(Counting, 10);
    assert!(caching.introspect(token, 0).expect("live").active);
    let rendered = format!("{caching:?}");
    assert!(!rendered.contains(token), "cache must not retain the raw token: {rendered}");
    assert!(rendered.contains("cached_entries: 1"), "redacted Debug shows counts: {rendered}");
    caching.revoke(token);
    assert!(caching.is_empty(), "revoke by token evicts the digest entry");

    let mut router =
        AuthRouter::new(vec![CredentialSource::ApiKey, CredentialSource::InternalToken]);
    router.add_api_key("api-secret-0123456789", "svc-a").expect("register api key");
    router.add_internal_token("internal-secret-0123456789").expect("register internal token");
    let rendered = format!("{router:?}");
    assert!(!rendered.contains("api-secret-0123456789"), "api key retained raw: {rendered}");
    assert!(
        !rendered.contains("internal-secret-0123456789"),
        "internal token retained raw: {rendered}"
    );
    assert!(rendered.contains("api_keys: 1"), "redacted Debug shows counts: {rendered}");
    assert!(rendered.contains("internal_tokens: 1"), "redacted Debug shows counts: {rendered}");
    assert!(
        router.authenticate(None, None, Some("api-secret-other"), None, None, 0).is_err(),
        "unregistered secret never authenticates"
    );
    let principal = router
        .authenticate(None, None, Some("api-secret-0123456789"), None, None, 0)
        .expect("registered api key");
    assert_eq!(principal.subject_id, "svc-a", "digest lookup resolves the subject");
    let internal = router
        .authenticate(None, None, None, Some("internal-secret-0123456789"), None, 0)
        .expect("registered internal token");
    assert_eq!(internal.source, CredentialSource::InternalToken);
    assert!(router.revoke_api_key("api-secret-0123456789"), "revoke by raw secret");
    assert!(
        router.authenticate(None, None, Some("api-secret-0123456789"), None, None, 0).is_err(),
        "revoked key no longer authenticates"
    );

    let basic = AuthRouter::new(vec![CredentialSource::Basic])
        .with_basic_user("user", "basic-secret-password");
    let rendered = format!("{basic:?}");
    assert!(!rendered.contains("basic-secret-password"), "basic password retained raw: {rendered}");
    assert!(
        basic.authenticate_basic(Some("Basic dXNlcjpiYXNpYy1zZWNyZXQtcGFzc3dvcmQ=")).is_ok(),
        "digest comparison still admits the registered password"
    );
    assert!(
        basic.authenticate_basic(Some("Basic dXNlcjp0aGUtd3JvbmctcGFzcw==")).is_err(),
        "wrong password rejected"
    );
}

#[test]
fn query_ticket_lifetime_cap_is_caller_supplied() {
    use orion_auth::{AccessFailure, AuthRouter, CredentialSource, TokenClaims, TokenIssuer};
    let issuer = TokenIssuer::new("k1", b"super-secret-signing-key".to_vec());
    let ticket = issuer
        .issue(&TokenClaims {
            sub: String::from("guest-9"),
            purpose: String::from("ticket"),
            iat: 1_000,
            exp: 1_000 + 3_600,
            auth_time: 1_000,
            ..Default::default()
        })
        .expect("sign long ticket");
    let strict = AuthRouter::new(vec![CredentialSource::Query]).with_issuer(issuer.clone());
    assert_eq!(
        strict.authenticate(None, None, None, None, Some(&ticket), 1_100),
        Err(AccessFailure::Unauthorized),
        "default 300s cap rejects the hour-long ticket"
    );
    let raised = AuthRouter::new(vec![CredentialSource::Query]).with_issuer(issuer.clone()).with_ticket_max_lifetime(7_200);
    assert!(raised.authenticate(None, None, None, None, Some(&ticket), 1_100).is_ok(), "raised cap admits it");
    let uncapped = AuthRouter::new(vec![CredentialSource::Query]).with_issuer(issuer).with_ticket_max_lifetime(0);
    assert!(uncapped.authenticate(None, None, None, None, Some(&ticket), 1_100).is_ok(), "zero means no cap");
}
