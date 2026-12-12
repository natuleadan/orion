//! Live HTTP E2E tests for opt-in identity serving (`/register`, `/login`, `/refresh`, `/logout`, `/me`).

#![cfg(all(feature = "auth", feature = "rest", feature = "resilience"))]

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use orion_auth::TokenIssuer;
use orion_codec::{JsonValue, parse_json};
use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, DomainError, OperationCall, OperationInvoker,
    OperationOutput,
};
use orion_facade::{
    AppBuilder, BindAddress, IdentityConfig, IdentityService, InMemoryIdentityStore,
    KeyedPasswordHasher, RegistrationClaimsPolicy, StartMode,
};
use orion_runtime::{HookRegistry, LifecycleEvent};

#[derive(Debug)]
struct FallbackInvoker;

impl OperationInvoker for FallbackInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            Ok(OperationOutput {
                status: 200,
                payload: call.operation.into_bytes(),
                metadata: BTreeMap::new(),
            })
        })
    }
}

fn ephemeral_addr() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind ephemeral")
        .local_addr()
        .expect("addr")
}

fn ready_hooks() -> (Arc<HookRegistry>, Arc<AtomicBool>) {
    let flag = Arc::new(AtomicBool::new(false));
    let f2 = Arc::clone(&flag);
    let mut reg = HookRegistry::new();
    reg.subscribe("ready", LifecycleEvent::ListenerReady, move |_| {
        f2.store(true, Ordering::Release);
    });
    (Arc::new(reg), flag)
}

async fn wait_ready(flag: &AtomicBool) {
    for _ in 0..80 {
        if flag.load(Ordering::Acquire) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("server did not emit ListenerReady in time");
}

fn send_http(addr: SocketAddr, method: &str, path: &str, auth: Option<&str>, body: &str) -> (u16, String, BTreeMap<String, JsonValue>) {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream.set_read_timeout(Some(Duration::from_secs(2))).expect("timeout");
    let auth_hdr = auth.map_or_else(String::new, |t| format!("Authorization: Bearer {t}\r\n"));
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\n{auth_hdr}Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).expect("write");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read");
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").expect("head split");
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .expect("status");
    let text = String::from_utf8_lossy(&raw[split + 4..]).into_owned();
    let parsed = match parse_json(&text) {
        Ok(JsonValue::Object(map)) => map,
        _ => BTreeMap::new(),
    };
    (status, text, parsed)
}

fn json_str<'a>(map: &'a BTreeMap<String, JsonValue>, key: &str) -> &'a str {
    match map.get(key) {
        Some(JsonValue::String(s)) => s.as_str(),
        other => panic!("expected string key {key}, got {other:?}"),
    }
}

#[test]
fn identity_serving_covers_register_lockout_me_refresh_reuse_and_logout() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(async {
        let addr = ephemeral_addr();
        let token = CancellationToken::new();
        let (hooks, ready) = ready_hooks();
        let service = Arc::new(IdentityService::new(
            Arc::new(InMemoryIdentityStore::new()),
            Arc::new(KeyedPasswordHasher::new(b"test-pepper-secret-material-32b!")),
            TokenIssuer::new("id-k1", b"identity-hmac-signing-key-32byte".to_vec()),
            IdentityConfig::default()
                .with_lockout(2, 60_000, 60_000)
                .with_registration_claims(RegistrationClaimsPolicy::AllowClientClaims),
        ));
        let app = AppBuilder::new()
            .with_mode(StartMode::Serve)
            .with_bind(BindAddress::Tcp(addr))
            .with_invoker(Arc::new(FallbackInvoker))
            .with_identity_service(Arc::clone(&service))
            .with_hooks(hooks)
            .with_cancellation(token.clone())
            .build()
            .expect("build");
        let server = tokio::spawn(async move { app.run().await });
        wait_ready(&ready).await;

        let handle = tokio::task::spawn_blocking(move || {
            let (st, _, _) = send_http(addr, "POST", "/auth/register", None, r#"{"username":"alice","password":""}"#);
            assert_eq!(st, 400, "empty password must fail 400");

            let (st, _, reg) = send_http(
                addr, "POST", "/auth/register", None,
                r#"{"username":"alice","password":"s3cr3t-password","roles":["admin"],"tenant_id":"org-1"}"#,
            );
            assert_eq!(st, 201, "registration must create user");
            let sub = json_str(&reg, "subject_id").to_owned();

            let (st, _, _) = send_http(addr, "POST", "/auth/register", None, r#"{"username":"alice","password":"other"}"#);
            assert_eq!(st, 409, "duplicate username must return 409");

            // Lockout engagement after 2 failed logins.
            for expected in [401_u16, 401, 429] {
                let (st, _, _) = send_http(addr, "POST", "/auth/login", None, r#"{"username":"alice","password":"wrong"}"#);
                assert_eq!(st, expected, "expected {expected} during lockout escalation");
            }

            // Fresh user logs in cleanly and hits /me.
            let (st, _, _) = send_http(
                addr, "POST", "/auth/register", None,
                r#"{"username":"bob","password":"bob-password-1","roles":["editor"],"tenant_id":"org-2"}"#,
            );
            assert_eq!(st, 201);
            let (st, _, login) = send_http(addr, "POST", "/auth/login", None, r#"{"username":"bob","password":"bob-password-1"}"#);
            assert_eq!(st, 200);
            let access1 = json_str(&login, "access_token").to_owned();
            let refresh1 = json_str(&login, "refresh_token").to_owned();
            assert_eq!(json_str(&login, "token_type"), "Bearer");

            let (st, me_raw, me) = send_http(addr, "GET", "/auth/me", Some(&access1), "");
            assert_eq!(st, 200);
            assert_eq!(json_str(&me, "username"), "bob");
            assert_eq!(json_str(&me, "tenant_id"), "org-2");
            assert!(!me_raw.contains("password_hash") && !me_raw.contains("bob-password-1"), "no secret leakage");
            assert_ne!(json_str(&me, "subject_id"), sub);

            // Wrong HTTP method rejected via adapter route metadata.
            let (st, _, _) = send_http(addr, "GET", "/auth/login", None, "");
            assert_eq!(st, 405, "GET on POST-only identity route must return 405");

            // Refresh rotation + reuse detection revoking entire family and session.
            let (st, _, ref_ok) = send_http(addr, "POST", "/auth/refresh", None, &format!(r#"{{"refresh_token":"{refresh1}"}}"#));
            assert_eq!(st, 200);
            let access2 = json_str(&ref_ok, "access_token").to_owned();
            let refresh2 = json_str(&ref_ok, "refresh_token").to_owned();
            assert_ne!(refresh1, refresh2);

            let (st, _, reuse) = send_http(addr, "POST", "/auth/refresh", None, &format!(r#"{{"refresh_token":"{refresh1}"}}"#));
            assert_eq!(st, 401);
            assert_eq!(json_str(&reuse, "code"), "IDENTITY_REFRESH_REUSE");
            let (st, _, _) = send_http(addr, "GET", "/auth/me", Some(&access2), "");
            assert_eq!(st, 401, "reuse detection must revoke active session access tokens");

            // Logout invalidates both /me and future /refresh, and requires proof of possession.
            verify_logout_and_pop(addr);
        });

        handle.await.expect("client task");
        token.cancel();
        let _ = server.await.expect("server join");
    });
}

fn verify_logout_and_pop(addr: SocketAddr) {
    let (st, _, login2) = send_http(addr, "POST", "/auth/login", None, r#"{"username":"bob","password":"bob-password-1"}"#);
    assert_eq!(st, 200, "login succeeds before logout");
    let access3 = json_str(&login2, "access_token").to_owned();
    let refresh3 = json_str(&login2, "refresh_token").to_owned();
    let (st, _, lo) = send_http(addr, "POST", "/auth/logout", Some(&access3), "");
    assert_eq!(st, 200, "bearer logout succeeds");
    assert_eq!(lo.get("revoked"), Some(&JsonValue::Bool(true)), "logout payload confirms revocation");
    assert_eq!(send_http(addr, "GET", "/auth/me", Some(&access3), "").0, 401, "logged-out access rejected");
    assert_eq!(send_http(addr, "POST", "/auth/refresh", None, &format!(r#"{{"refresh_token":"{refresh3}"}}"#)).0, 401, "logged-out refresh rejected");

    let (st, _, l4) = send_http(addr, "POST", "/auth/login", None, r#"{"username":"bob","password":"bob-password-1"}"#);
    assert_eq!(st, 200, "re-login succeeds");
    let access4 = json_str(&l4, "access_token").to_owned();
    let refresh4 = json_str(&l4, "refresh_token").to_owned();
    let sid4 = json_str(&l4, "session_id").to_owned();
    assert!(sid4.starts_with("ses_") && sid4.len() > 24, "opaque session id");
    let (fam4, jti4) = refresh4.split_once('.').expect("family.jti");
    assert!(fam4.starts_with("fam_") && fam4.len() > 24 && jti4.starts_with("rt_") && jti4.len() > 24, "opaque refresh tokens");
    assert_eq!(send_http(addr, "POST", "/auth/logout", None, &format!(r#"{{"session_id":"{sid4}"}}"#)).0, 401, "bare session_id logout rejected");
    assert_eq!(send_http(addr, "POST", "/auth/logout", None, &format!(r#"{{"refresh_token":"{fam4}.forged"}}"#)).0, 401, "wrong jti logout rejected");
    assert_eq!(send_http(addr, "GET", "/auth/me", Some(&access4), "").0, 200, "failed logout probes leave session intact");
    let (st, _, lo4) = send_http(addr, "POST", "/auth/logout", None, &format!(r#"{{"refresh_token":"{refresh4}"}}"#));
    assert_eq!(st, 200, "valid refresh_token proves possession and logs out");
    assert_eq!(lo4.get("revoked"), Some(&JsonValue::Bool(true)), "refresh logout payload confirms revocation");
    assert_eq!(send_http(addr, "GET", "/auth/me", Some(&access4), "").0, 401, "refresh-token logout revokes session");
}

#[test]
fn default_registration_strips_client_claims_to_server_defaults() {
    let strict = IdentityService::new(
        Arc::new(InMemoryIdentityStore::new()),
        Arc::new(KeyedPasswordHasher::new(b"test-pepper-secret-material-32b!")),
        TokenIssuer::new("strict-k1", b"strict-hmac-signing-key-32bytes!".to_vec()),
        IdentityConfig::default(),
    );
    let r = strict
        .handle_http("POST", "/auth/register", br#"{"username":"eve","password":"eve-password","roles":["admin"],"tenant_id":"org-x"}"#, &BTreeMap::new())
        .expect("register");
    assert_eq!(r.status, 201);
    let l = strict
        .handle_http("POST", "/auth/login", br#"{"username":"eve","password":"eve-password"}"#, &BTreeMap::new())
        .expect("login");
    let JsonValue::Object(login_map) = parse_json(&String::from_utf8_lossy(&l.body)).expect("json") else {
        panic!("login object");
    };
    let tok = json_str(&login_map, "access_token");
    let hdrs = BTreeMap::from([(String::from("authorization"), format!("Bearer {tok}"))]);
    let me = strict.handle_http("GET", "/auth/me", b"", &hdrs).expect("me");
    assert_eq!(me.status, 200);
    let JsonValue::Object(me_map) = parse_json(&String::from_utf8_lossy(&me.body)).expect("json") else {
        panic!("me object");
    };
    assert_eq!(me_map.get("roles"), Some(&JsonValue::Array(Vec::new())), "default strips client roles");
    assert!(!me_map.contains_key("tenant_id"), "default strips client tenant");
}
