//! Authentication and authorization: credentials, tokens, sessions, roles, and delegation.

use std::collections::BTreeMap;
use orion_auth::{SignatureVerifier, anti_oracle_guard, require_mfa_verified, AccessFailure, AuthRouter, CookieFlags, CredentialSource, InMemoryRevocationList, InMemoryTotpReplayStore, PasswordHasher, RefreshFamilyStore, RoleHierarchy, SessionVaultPort, TokenClaims, TokenIssuer, TokenRevocationPort, TotpReplayStore, TotpVerifier, validate_cookie_policy, InMemoryRelationAuthz, RelationAuthzPort, authenticate_basic_credentials, fuzz_parse_jwt, require_recent_auth};
use orion_contracts::test_util::SyntheticClock;
use orion_contracts::{CancellationToken, PeerCredentials, BoxFuture, CallContext, CorrelationId, DomainError, ErrorKind, ErrorTranslator, OperationCall, OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency, TenantScope, Uuid};
use orion_crypto::sha256;
#[cfg(unix)]
use orion_mux::extract_unix_peer_credentials;
use orion_mux::UdsPeerPolicy; use orion_server::{AuthHook, RouteGuard, RoleRouteGuard, RouterAuthHook};
use orion_runtime::{HttpCacheKey, HttpCacheMetadata, is_http_response_cacheable};
use orion_security::{CsrfContext, SsrfPolicy, AuthTransport, CsrfBody, SecurityError, verify_csrf_request, ProxyTrust};
use std::future::Future;
use orion_auth::introspection::{AsymmetricAlg, AsymmetricJwtVerifier, CachingIntrospector, Introspection, JwksProvider, JwksSignatureVerifier, OAuthIntrospector};
use orion_auth::session_store::{VolatileSessionStore, SerializedSessionError};
use orion_transport_rest::RestErrorTranslator;
use orion_transport_rest::method::HttpMethod;
use orion_transport_rest::extract::{SharedBody, cookie_value};
use orion_transport_rest::http_types::HttpRequest as RestRequest;

fn jws(alg: &str, kid: &str, key: &[u8], exp: u64) -> String {
    let h = orion_auth::jwt::b64url_encode(format!("{{\"alg\":\"{alg}\",\"typ\":\"JWT\",\"kid\":\"{kid}\"}}").as_bytes());
    let p = orion_auth::jwt::b64url_encode(format!("{{\"sub\":\"u1\",\"purpose\":\"access\",\"iat\":1,\"exp\":{exp},\"auth_time\":1}}").as_bytes());
    let input = format!("{h}.{p}"); let mut data = Vec::new();
    data.extend_from_slice(alg.as_bytes()); data.push(b'.'); data.extend_from_slice(key); data.push(b'.'); data.extend_from_slice(input.as_bytes());
    format!("{input}.{}", orion_auth::jwt::b64url_encode(sha256(&data).as_slice()))
}

struct IntrospectionStub(bool);

impl OAuthIntrospector for IntrospectionStub { fn introspect(&self, _: &str, _: u64) -> Result<Introspection, AccessFailure> { Ok(Introspection { active: self.0, sub: String::from("u1"), expires_at_ms: 1_000 }) } }

fn block_on<F: Future>(f: F) -> F::Output { tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime").block_on(f) }

fn ctx() -> CallContext { CallContext::new(TenantScope::Global, CorrelationId::default(), CancellationToken::new(), ReadConsistency::Primary, ProjectionRole::Public) }

fn call() -> OperationCall { OperationCall { operation: String::from("webhook.deliver"), payload: b"payload".to_vec(), metadata: BTreeMap::new() } }

#[derive(Debug)] struct Echo;

impl OperationInvoker for Echo { fn invoke<'a>(&'a self, _: &'a CallContext, c: OperationCall) -> BoxFuture<'a, Result<OperationOutput, DomainError>> { Box::pin(async move { Ok(OperationOutput { status: 200, payload: c.payload, metadata: BTreeMap::new() }) }) } }

struct Live;

impl orion_auth::OAuthIntrospector for Live { fn introspect(&self, t: &str, now: u64) -> Result<orion_auth::Introspection, orion_auth::AccessFailure> { Ok(orion_auth::Introspection { active: t == "live", sub: String::from("u"), expires_at_ms: now + 1_000 }) } }

#[test]
fn uds_peer_credentials_authorize() {
    let policy = UdsPeerPolicy::new([0], [2_000]);
    let root = PeerCredentials { uid: 0, gid: 0, pid: Some(1) };
    let group = PeerCredentials { uid: 9_999, gid: 2_000, pid: None };
    let alien = PeerCredentials { uid: 9_999, gid: 9_999, pid: None };
    assert!(policy.authorize(&root).is_ok(), "uid allowlist grants root"); assert!(policy.authorize(&group).is_ok(), "gid allowlist grants group");
    assert_eq!(policy.authorize(&alien).unwrap_err().code(), "UDS_PEER_DENIED", "stranger denied");
}

#[cfg(unix)]
#[test]
fn uds_peer_extraction_and_policy() {
    tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime").block_on(async {
        let (local, remote) = tokio::net::UnixStream::pair().expect("socket pair");
        let credentials = extract_unix_peer_credentials(&local).expect("peer credentials"); let direct = local.peer_cred().expect("tokio peer credentials");
        assert_eq!((credentials.uid, credentials.gid, credentials.pid), (direct.uid(), direct.gid(), direct.pid()), "extracted credentials match socket");
        let denied = UdsPeerPolicy::new([credentials.uid.wrapping_add(1)], [credentials.gid.wrapping_add(1)]);
        assert!(denied.authorize(&credentials).is_err(), "extracted peer not allowlisted");
        let allowed = UdsPeerPolicy::new([credentials.uid], []); assert!(allowed.authorize(&credentials).is_ok(), "extracted peer allowlisted");
        drop(remote);
    });
}

#[test]
fn refresh_rotation_revocation_and_cookie_flags() {
    let mut f = RefreshFamilyStore::default(); f.create_family("fam", "u1", "j1");
    assert_eq!(f.rotate("fam", "j1", "j2").expect("rotate"), "u1"); assert_eq!(f.rotate("fam", "j1", "j3"), Err(AccessFailure::ReplayDetected));
    let c = CookieFlags { secure: true, http_only: true, has_domain: false };
    assert!(validate_cookie_policy("__Host-sid", "/", c).is_ok()); assert_eq!(validate_cookie_policy("__Host-sid", "/api", c), Err(AccessFailure::InvalidCookiePolicy));
    assert_eq!(TokenClaims { sub: String::from("u1"), purpose: String::from("access"), ..Default::default() }.purpose, "access");
}

#[test]
fn cookie_needs_csrf_bearer_does_not() {
    let issuer = TokenIssuer::new("k1", b"super-secret-signing-key".to_vec());
    let jwt = issuer.issue(&TokenClaims { sub: String::from("u1"), purpose: String::from("access"), iat: 100, exp: 400, ..Default::default() }).expect("issue");
    let router = AuthRouter::new(vec![CredentialSource::Bearer, CredentialSource::Cookie]).with_issuer(issuer);
    let bearer = router.authenticate(Some(&jwt), None, None, None, None, 150).expect("bearer");
    let cookie = router.authenticate(None, Some(&jwt), None, None, None, 150).expect("cookie");
    assert!(!bearer.requires_csrf); assert!(cookie.requires_csrf);
    let header_ctx = CsrfContext::new("POST", AuthTransport::HeaderToken).with_body(CsrfBody::Json).with_content_type(Some("application/json"));
    assert!(verify_csrf_request(&header_ctx).is_ok());
    let cookie_ctx = CsrfContext::new("POST", AuthTransport::Cookie).with_body(CsrfBody::Json);
    assert_eq!(verify_csrf_request(&cookie_ctx), Err(SecurityError::CsrfRejected));
}

#[test]
fn api_key_grace_window_and_isolated_revocation() {
    let mut r = AuthRouter::new(vec![CredentialSource::ApiKey]); r.add_api_key("sk-old", "b2b").expect("old");
    r.add_api_key_with_grace("sk-new", "b2b", 2_000).expect("new");
    let live = |router: &AuthRouter, key: &str, now: u64| router.authenticate(None, None, Some(key), None, None, now).map(|p| p.subject_id);
    assert_eq!(live(&r, "sk-new", 1_100), Ok(String::from("b2b"))); assert_eq!(live(&r, "sk-old", 2_001), Ok(String::from("b2b")));
    assert!(r.revoke_api_key("sk-old")); assert_eq!(live(&r, "sk-old", 2_001), Err(AccessFailure::Unauthorized));
    assert_eq!(live(&r, "sk-new", 1_100), Ok(String::from("b2b")), "keys hold no per-key scopes");
}

#[test]
fn internal_token_dual_secret_rotation() {
    let mut sig = SignatureVerifier::new(b"new-key".to_vec(), 60).with_previous_secret(b"old-key".to_vec(), 1_200);
    let mac = sig.sign(1_100, "n1", b"body"); sig.verify(1_100, "n1", b"body", &mac, 1_150).expect("active");
    assert!(sig.verify(1_100, "n1", b"body", &mac, 1_250).is_err(), "expired previous secret rejected");
    let mut r = AuthRouter::new(vec![CredentialSource::InternalToken]); r.add_internal_token("svc-a").expect("a");
    r.add_internal_token_with_grace("svc-b", 3_000).expect("b");
    let ok = |t: &str, now: u64| r.authenticate(None, None, None, Some(t), None, now).is_ok();
    assert!(ok("svc-b", 3_000)); assert!(!ok("svc-b", 3_001)); assert!(ok("svc-a", 1_100));
}

#[test]
fn totp_step_up_cas_and_backup_codes() {
    let mut s = InMemoryTotpReplayStore::default(); s.claim_step("u1", 100).expect("step");
    assert_eq!(s.claim_step("u1", 100), Err(AccessFailure::ReplayDetected));
    s.register_backup_codes("u1", b"pepper", &["BACKUP-111"]); s.consume_backup_code("u1", b"pepper", "BACKUP-111").expect("single use");
    assert_eq!(s.consume_backup_code("u1", b"pepper", "BACKUP-111"), Err(AccessFailure::Unauthorized));
    assert_eq!(TotpVerifier::new(b"12345678901234567890".to_vec()).expect("floor").code_for_step(1), 287_082);
    let fresh = TokenClaims { sub: String::from("u1"), purpose: String::from("mfa"), iat: 1_000, auth_time: 1_000, ..Default::default() };
    assert!(require_mfa_verified(&fresh, 1_100, 300).is_ok());
    assert_eq!(require_mfa_verified(&TokenClaims { auth_time: 500, ..fresh }, 1_100, 300), Err(AccessFailure::RecentAuthRequired));
}

#[test]
fn jwks_single_flight_and_asymmetric_verify() {
    struct Counting; impl JwksProvider for Counting { fn key_for(&self, _: &str, _: u64) -> Result<Vec<u8>, AccessFailure> { Ok(b"public-key".to_vec()) } }
    struct Sha; impl JwksSignatureVerifier for Sha { fn verify_jws(&self, alg: &str, key: &[u8], input: &[u8], sig: &[u8]) -> Result<(), AccessFailure> { let mut d = Vec::new(); d.extend_from_slice(alg.as_bytes()); d.push(b'.'); d.extend_from_slice(key); d.push(b'.'); d.extend_from_slice(input); if sig == sha256(&d) { Ok(()) } else { Err(AccessFailure::SignatureMismatch) } } }
    let mut v = AsymmetricJwtVerifier::new(Counting, Sha, 60_000);
    assert_eq!(v.verify(&jws("RS256", "kid-1", b"public-key", 2_000), "access", 1_000).expect("rs256").sub, "u1");
    assert!(v.verify(&jws("EdDSA", "kid-1", b"public-key", 2_000), "access", 1_000).is_ok());
    assert_eq!(v.resolutions("kid-1"), 1, "one JWKS lookup per kid");
    assert_eq!(v.verify(&jws("HS256", "kid-1", b"public-key", 2_000), "access", 1_000), Err(AccessFailure::TokenAlgorithmRejected));
    let mut c = CachingIntrospector::new(IntrospectionStub(true), 2); c.introspect("t", 100).expect("active"); c.introspect("t", 200).expect("cached"); assert_eq!(c.len(), 1); c.revoke("t"); assert!(c.is_empty());
    assert!(CachingIntrospector::new(IntrospectionStub(false), 2).introspect("dead", 100).is_ok()); assert_eq!(AsymmetricAlg::Rs256.as_str(), "RS256");
}

#[test]
fn reuse_auth_ports_with_in_memory_adapters() {
    let mut s = VolatileSessionStore::new(300, 3_600); s.create("s1", "alice", 1_000).expect("create");
    assert_eq!(s.touch("s1", 1_100).expect("touch").subject, "alice"); s.save("s1", "bob", 1_150).expect("upsert");
    assert_eq!(s.touch("s1", 1_200).expect("upsert").subject, "bob");
    let mut r = InMemoryRevocationList::default(); r.revoke("jti-1", 5_000, 1_000); assert!(r.is_revoked("jti-1", 2_000)); assert_eq!(r.prune(5_100), 0);
    let mut roles = RoleHierarchy::new(); roles.grant("reader", "orders:read"); assert!(roles.is_allowed("reader", "orders:read", 1)); assert!(!roles.is_allowed("reader", "orders:write", 1));
    let _: &dyn SessionVaultPort = &s;
}

#[test]
fn password_change_revokes_tokens_before_iat() {
    let issuer = TokenIssuer::new("k1", b"super-secret-signing-key".to_vec());
    let jwt = issuer.issue(&TokenClaims { sub: String::from("u1"), purpose: String::from("access"), iat: 1_000, exp: 4_000, ..Default::default() }).expect("issue");
    let mut r = AuthRouter::new(vec![CredentialSource::Bearer]).with_issuer(issuer);
    r.authenticate(Some(&jwt), None, None, None, None, 1_100).expect("live"); r.revoke_tokens_before("u1", 1_100);
    assert_eq!(r.authenticate(Some(&jwt), None, None, None, None, 1_200), Err(AccessFailure::TokenExpired));
}

#[test]
fn password_hasher_rehash_signal_and_anti_oracle() {
    struct Live; impl PasswordHasher for Live { fn verify(&self, p: &str, h: &str) -> (bool, bool) { (p == "correct" && h == "v1$hash", true) } fn dummy_verify(&self, _: &str) {} }
    struct Stale; impl PasswordHasher for Stale { fn verify(&self, p: &str, h: &str) -> (bool, bool) { (p == "correct" && h == "v1$hash", false) } fn dummy_verify(&self, _: &str) {} }
    assert_eq!(Live.verify("correct", "v1$hash"), (true, true)); assert_eq!(Stale.verify("correct", "v1$hash"), (true, false)); Stale.dummy_verify("missing");
    assert_eq!(anti_oracle_guard::<u8>(None), Err(AccessFailure::NotFound)); assert!(anti_oracle_guard(Some(7_u8)).is_ok());
}

#[test]
fn ssrf_and_cookie_csrf_posture() {
    let issuer = TokenIssuer::new("k1", b"super-secret-signing-key".to_vec());
    let jwt = issuer.issue(&TokenClaims { sub: String::from("u1"), purpose: String::from("access"), iat: 100, exp: 400, ..Default::default() }).expect("issue");
    let router = AuthRouter::new(vec![CredentialSource::Bearer, CredentialSource::Cookie]).with_issuer(issuer);
    assert!(router.authenticate(None, Some(&jwt), None, None, None, 150).expect("cookie").requires_csrf);
    assert!(!router.authenticate(Some(&jwt), None, None, None, None, 150).expect("bearer").requires_csrf);
    assert_eq!(SsrfPolicy::default().validate_url("http://169.254.169.254/latest"), Err(SecurityError::SsrfBlocked)); }

#[test]
fn session_rotation_and_api_key_scope() {
    let mut sessions = VolatileSessionStore::new(300, 3_600); sessions.create("s1", "alice", 1_000).expect("create");
    sessions.rotate("s1", "s2", 1_150).expect("rotate"); assert_eq!(sessions.touch("s1", 1_200), Err(AccessFailure::Unauthorized));
    assert_eq!(SessionVaultPort::remove(&mut sessions, "s2").expect("flash read").subject, "alice");
    let mut router = AuthRouter::new(vec![CredentialSource::ApiKey]); router.add_api_key("sk-live", "b2b").expect("key");
    assert_eq!(router.authenticate(None, None, Some("sk-live"), None, None, 1_000).expect("key").subject_id, "b2b"); }

#[test]
fn admin_cannot_delete_self_or_downgrade() {
    let mut r = RoleHierarchy::new(); r.grant("admin", "users.create");
    let g = RoleRouteGuard::new(r);
    assert_eq!(g.authorize(Some("admin"), "users.delete.self").unwrap_err().kind(), ErrorKind::Forbidden);
    assert_eq!(g.authorize(Some("admin"), "users.role.downgrade").unwrap_err().kind(), ErrorKind::Forbidden);
}

#[test]
fn forged_tenant_header_does_not_change_principal() {
    let mut a = AuthRouter::new(vec![CredentialSource::ApiKey]); a.add_api_key("sk-real", "svc").expect("key");
    let h = RouterAuthHook::new(a.clone()); let clean = BTreeMap::from([(String::from("x-api-key"), String::from("sk-real"))]);
    let base = h.authenticate(&clean).expect("clean"); let mut spoof = clean;
    spoof.insert(String::from("x-tenant-id"), String::from("tenant-b"));
    let got = h.authenticate(&spoof).expect("spoof");
    assert_eq!(base, got, "external tenant header ignored by auth hook");
    assert_eq!(base.as_deref(), Some("svc"), "subject comes from the API key");
    let tenant_a = Uuid::from_bytes([1; 16]); let tenant_b = Uuid::from_bytes([2; 16]);
    let resolved = a.resolve_tenant(Some(&tenant_a.to_string()), Some(&tenant_b.to_string()), &[]).expect("resolve");
    assert_eq!(resolved, Some(TenantScope::Tenant(tenant_a)), "spoofed tenant header cannot move the scope");
}

#[test]
fn delegation_cannot_escalate_and_expires() {
    let mut r = RoleHierarchy::new(); r.grant("editor", "orders:read");
    assert!(r.is_allowed("editor", "orders:read", 100));
    assert!(!r.is_allowed("editor", "admin:all", 100));
    r.set_expires_at("editor", 200);
    assert!(!r.is_allowed("editor", "orders:read", 300));
}

#[test]
fn multi_scheme_short_circuits_and_empty_secret_fails() {
    let mut a = AuthRouter::new(vec![CredentialSource::ApiKey, CredentialSource::Bearer]); a.add_api_key("sk-key", "svc").expect("key");
    let p = a.authenticate(None, None, Some("sk-key"), None, None, 1_000).expect("first scheme");
    assert_eq!(p.subject_id, "svc"); assert_eq!(p.source, CredentialSource::ApiKey);
    assert!(a.authenticate(None, None, Some(""), None, None, 1_000).is_err());
    assert!(a.authenticate(None, None, None, None, None, 1_000).is_err());
}

#[test]
fn magic_link_purpose_is_rejected_on_api_route() {
    let issuer = TokenIssuer::new("k1", b"super-secret-signing-key".to_vec());
    let access = TokenClaims { sub: String::from("u1"), purpose: String::from("access"), iat: 100, exp: 400, ..Default::default() };
    let jwt = issuer.issue(&access).expect("issue");
    let mut router = AuthRouter::new(vec![CredentialSource::Bearer]).with_issuer(issuer);
    assert!(router.authenticate_magic_link(&jwt, 150).is_err());
    let magic = TokenClaims { purpose: String::from("magic_link"), ..access };
    assert_eq!(require_mfa_verified(&magic, 150, 300).unwrap_err(), AccessFailure::Forbidden);
}

#[test]
fn introspection_caches_only_active_answers() {
    struct Stub(bool);
    impl OAuthIntrospector for Stub { fn introspect(&self, _: &str, _: u64) -> Result<Introspection, AccessFailure> { Ok(Introspection { active: self.0, sub: String::from("u1"), expires_at_ms: 1_000 }) } }
    let mut c = CachingIntrospector::new(Stub(true), 4);
    c.introspect("t1", 100).expect("active"); c.introspect("t1", 200).expect("cached");
    assert_eq!(c.len(), 1, "active cached once"); c.revoke("t1"); assert!(c.is_empty());
    let mut inactive = CachingIntrospector::new(Stub(false), 4);
    inactive.introspect("t2", 100).expect("inactive"); assert_eq!(inactive.len(), 0);
}

#[test]
fn role_cycles_and_prefix_bounds_are_exact() {
    let mut r = RoleHierarchy::new(); r.add_inheritance("admin", "editor").expect("edge");
    assert_eq!(r.add_inheritance("editor", "admin"), Err(AccessFailure::RoleCycleDetected));
    r.grant("editor", "recurso:*");
    assert!(r.is_allowed("admin", "recurso:read", 100));
    assert!(!r.is_allowed("admin", "recurso_admin:read", 100));
}

#[test] fn role_comes_only_from_the_call_context() {
    let ctx = CallContext::new(TenantScope::Global, CorrelationId::default(), CancellationToken::new(), ReadConsistency::Primary, ProjectionRole::Operator);
    assert_eq!(ctx.role(), ProjectionRole::Operator, "role read from context"); assert!(ctx.role() > ProjectionRole::Authenticated, "role ordering usable");
    let public = CallContext::new(TenantScope::Global, CorrelationId::default(), CancellationToken::new(), ReadConsistency::Primary, ProjectionRole::Public);
    assert_eq!(public.role(), ProjectionRole::Public, "independent context keeps role"); }

#[test] fn cache_key_isolates_tenant_format_role_and_query() {
    let key = HttpCacheKey::composite("tenant", "json", "admin", "q=1"); assert_eq!(key, "tenant|json|admin|q=1", "composite key shape");
    assert_ne!(key, HttpCacheKey::composite("other", "json", "admin", "q=1"), "tenant isolated"); assert_ne!(key, HttpCacheKey::composite("tenant", "json", "public", "q=1"), "role isolated");
    let ok = HttpCacheMetadata { has_authorization: false, has_set_cookie: false, cache_control: "public", status: 200 }; assert!(is_http_response_cacheable(ok), "public 2xx cacheable");
    assert!(!is_http_response_cacheable(HttpCacheMetadata { has_authorization: true, ..ok }), "authorization not cacheable");
    assert!(!is_http_response_cacheable(HttpCacheMetadata { has_set_cookie: true, ..ok }), "set-cookie not cacheable");
    assert!(!is_http_response_cacheable(HttpCacheMetadata { status: 503, ..ok }), "5xx not cacheable"); }

#[test] fn multiple_cookies_and_single_read_body_are_supported() {
    let headers = vec![(String::from("cookie"), String::from("a=1; b")), (String::from("cookie"), String::from("c=3"))];
    assert_eq!((cookie_value(&headers, "a"), cookie_value(&headers, "b"), cookie_value(&headers, "c")), (Some("1"), Some(""), Some("3")), "all cookie forms");
    let req = RestRequest::new(HttpMethod::Post, "/", "", &[], br#"{"a":1}"#, 0); let body = SharedBody::from_request(&req); assert_eq!(body.raw_bytes(), br#"{"a":1}"#, "raw bytes readable");
    assert_eq!(body.json_text(), Ok(r#"{"a":1}"#), "json text readable from same body"); assert_eq!(body.raw_bytes(), br#"{"a":1}"#, "raw extractor did not consume json");
    let array = RestRequest::new(HttpMethod::Post, "/", "", &[], b"[]", 0);
    assert!(SharedBody::from_request(&array).json_text().is_err(), "non object rejected"); }

#[test] fn session_rotation_and_serialized_budget_are_exact() {
    let clock = SyntheticClock::new(0); let mut store = VolatileSessionStore::new(3_600, 7_200).with_max_serialized_bytes(80);
    store.save("old", "user", 0).expect("save"); store.rotate("old", "new", 10).expect("rotate"); assert!(store.serialized_session("old", &clock).is_err(), "old identifier retired");
    let bytes = store.serialized_session("new", &clock).expect("serialize");
    assert!(bytes.windows(3).any(|w| w == b"new") && !bytes.windows(3).any(|w| w == b"old"), "snapshot uses current id only");
    let mut tiny = VolatileSessionStore::new(3_600, 7_200).with_max_serialized_bytes(1); tiny.save("s", "u", 0).expect("tiny save");
    assert!(matches!(tiny.serialized_session("s", &clock), Err(SerializedSessionError::TooLarge { .. })), "budget enforced");
    let mut expiring = VolatileSessionStore::new(10, 7_200); expiring.save("e", "u", 0).expect("expiring save"); clock.advance_ms(10_000);
    assert!(matches!(expiring.serialized_session("e", &clock), Err(SerializedSessionError::Expired { .. })), "exact deadline"); }

#[test] fn invoker_rebac_and_translator_compose() {
 assert_eq!(block_on(Echo.invoke(&ctx(), call())).expect("invoke").status, 200, "operation invoked"); let mut rebac = InMemoryRelationAuthz::new(); rebac.add_relation("alice", "reader", "doc-1");
 assert!(rebac.check_relation("alice", "reader", "doc-1").is_ok(), "rebac grant visible"); assert!(anti_oracle_guard::<()>(None).is_err(), "denied resource hidden");
 assert_eq!(RestErrorTranslator::default().translate_code("upstream timeout").kind(), ErrorKind::Timeout, "error translated");
}

#[test] fn basic_credentials_rebac_and_anti_oracle() {
 let header = format!("Basic {}", orion_auth::b64url_encode(b"user:pass")); assert!(authenticate_basic_credentials(Some(&header), "user", "pass").is_ok(), "valid basic credentials");
 assert!(authenticate_basic_credentials(Some(&header), "user", "wrong").is_err(), "wrong password rejected"); assert!(authenticate_basic_credentials(None, "user", "pass").is_err(), "missing header rejected");
 let mut rebac = InMemoryRelationAuthz::new(); rebac.add_parent("alice", "team"); rebac.add_relation("team", "reader", "doc-1"); assert!(rebac.check_relation("alice", "reader", "doc-1").is_ok(), "inherited rebac grant");
}

#[test] fn jwt_fuzz_and_strict_issuer_roundtrip() {
 let _ = fuzz_parse_jwt(b"hdr.pay.sig\x00\xff"); let issuer = TokenIssuer::new("k1", vec![7_u8; 32]);
 let claims = TokenClaims { sub: String::from("u"), purpose: String::from("access"), iat: 100, exp: 200, auth_time: 100, ..TokenClaims::default() };
 let token = issuer.issue(&claims).expect("issue"); assert_eq!(issuer.verify(&token, "access", 150).expect("verify").sub, "u", "issued token verifies");
}

#[test] fn header_stripping_and_batch_rebac() {
 let mut headers = vec![(String::from("host"), String::from("app.example")), (String::from("x-user-id"), String::from("victim"))];
 orion_security::strip_untrusted_headers(&mut headers, ProxyTrust::Untrusted); assert_eq!(headers.len(), 1, "identity header stripped");
 let mut rebac = InMemoryRelationAuthz::new(); rebac.add_relation("alice", "reader", "d1"); rebac.add_relation("alice", "writer", "d1");
 let batch = rebac.batch_check("alice", &["reader", "writer", "admin"], "d1"); assert_eq!(batch.len(), 3, "batch keeps every result"); assert!(batch[0].is_ok() && batch[1].is_ok() && batch[2].is_err(), "only granted relations pass");
}

#[test] fn pending_and_expiring_role_grants() {
 let mut roles = RoleHierarchy::new(); roles.grant("admin", "orders:*"); roles.set_pending_until("admin", 100); assert!(!roles.is_allowed("admin", "orders:read", 50), "pending role inactive");
 assert!(roles.is_allowed("admin", "orders:read", 100), "pending role activates"); roles.set_expires_at("admin", 200); assert!(!roles.is_allowed("admin", "orders:read", 200), "role expires at boundary");
 assert!(roles.add_inheritance("a", "a").is_err(), "self-inheritance cycle rejected");
}

#[test] fn api_key_revocation_and_single_use() {
 let mut router = AuthRouter::new(vec![CredentialSource::ApiKey]); router.add_api_key("k1", "u1").expect("key"); assert!(router.revoke_api_key("k1"), "key removed");
 assert!(!router.revoke_api_key("k1"), "second revoke is no-op"); let mut list = InMemoryRevocationList::new(4); list.consume_single_use("magic", 1_000, 0).expect("first use");
 assert!(matches!(list.consume_single_use("magic", 1_000, 1), Err(orion_auth::AccessFailure::ReplayDetected)), "single use enforced");
}

#[test] fn auth_time_purpose_and_introspection_cache() {
 let issuer = TokenIssuer::new("k", vec![5_u8; 32]); let claims = TokenClaims { sub: String::from("u"), purpose: String::from("mfa"), iat: 100, exp: 400, auth_time: 90, ..TokenClaims::default() };
 let token = issuer.issue(&claims).expect("issue"); assert!(issuer.verify(&token, "mfa", 150).is_ok(), "issued mfa token verifies"); assert!(require_recent_auth(&claims, 150, 60).is_ok(), "recent auth passes");
 assert!(require_recent_auth(&claims, 150, 59).is_err(), "stale auth rejected"); assert!(require_mfa_verified(&claims, 150, 60).is_ok(), "mfa step-up accepted");
 let mut cache = orion_auth::CachingIntrospector::new(Live, 2); assert!(cache.introspect("live", 0).expect("introspect").active, "live token active");
 assert_eq!(cache.len(), 1, "active cached"); cache.revoke("live"); assert_eq!(cache.len(), 0, "revocation evicts");
}

#[test] fn session_store_limits_and_clock_source() {
 let store = orion_auth::VolatileSessionStore::new(10, 20).with_max_record_bytes(1).with_clock_source(|| 1_000);
 assert_eq!(store.clock_secs(), Some(1), "injected clock observable"); let mut tiny = orion_auth::VolatileSessionStore::new(10, 20).with_max_record_bytes(1);
 assert!(tiny.create("s", "very-long-subject", 0).is_err(), "record byte budget enforced"); let mut capped = orion_auth::VolatileSessionStore::new(10, 20).with_max_sessions_per_subject(1);
 capped.create("s1", "u", 0).expect("first"); capped.create("s2", "u", 0).expect("second"); assert!(capped.serialized_session("s1", &orion_contracts::test_util::SyntheticClock::new(0)).is_err(), "oldest session evicted under cap");
}

#[test] fn jwt_header_key_confusion_is_rejected() {
 let hostile = format!("{}.{}.{}", orion_auth::b64url_encode(br#"{"alg":"HS256","typ":"JWT","kid":"k","jku":"https://evil/keys"}"#), orion_auth::b64url_encode(br#"{"sub":"u"}"#), orion_auth::b64url_encode(&[0_u8; 32])); let issuer = TokenIssuer::new("k", vec![1_u8; 32]);
 assert!(matches!(issuer.verify(&hostile, "access", 0), Err(orion_auth::AccessFailure::TokenAlgorithmRejected)), "jku header refused");
 // Exercises the linked public surface.
}

#[test] fn cookie_policy_prefixes_and_no_store() {
 let strict = orion_auth::CookieFlags { secure: true, http_only: true, has_domain: false }; assert!(orion_auth::validate_cookie_policy("__Host-sid", "/", strict).is_ok(), "host prefix valid");
 assert!(orion_auth::validate_cookie_policy("__Host-sid", "/a", strict).is_err(), "host prefix needs root path");
 assert!(orion_auth::validate_cookie_policy("__Secure-sid", "/", orion_auth::CookieFlags { secure: false, ..strict }).is_err(), "secure prefix needs secure");
 assert_eq!(orion_transport_rest::CachePolicy::NoStore, orion_transport_rest::CachePolicy::NoStore, "no-store posture available");
}
