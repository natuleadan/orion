//! Served HTTP tests for signed CSRF cookie issuance, reuse and mutation rotation.

#![cfg(all(feature = "resilience", feature = "auth"))]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use orion_auth::{AuthRouter, CredentialSource, TokenClaims, TokenIssuer};
use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, DomainError, OperationCall, OperationInvoker,
    OperationOutput,
};
use orion_runtime::{HookRegistry, LifecycleEvent};
use orion_server::{
    AppBuilder, BindAddress, CsrfCookieMode, Pipeline, RouterAuthHook, StartMode,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

#[derive(Debug)]
struct CountingInvoker {
    calls: Arc<AtomicUsize>,
}

impl OperationInvoker for CountingInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            let mut metadata = BTreeMap::new();
            metadata.insert(String::from("x-csrf-token"), String::from("stale-handler-token"));
            Ok(OperationOutput {
                status: 200,
                payload: call.operation.into_bytes(),
                metadata,
            })
        })
    }
}

fn ephemeral_addr() -> SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind ephemeral")
        .local_addr()
        .expect("addr")
}

fn ready_hooks() -> (Arc<HookRegistry>, Arc<AtomicBool>) {
    let flag = Arc::new(AtomicBool::new(false));
    let sink = Arc::clone(&flag);
    let mut reg = HookRegistry::new();
    reg.subscribe("ready", LifecycleEvent::ListenerReady, move |_| {
        sink.store(true, Ordering::Release);
    });
    (Arc::new(reg), flag)
}

async fn wait_ready(flag: &AtomicBool) {
    for _ in 0..200 {
        if flag.load(Ordering::Acquire) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("server did not emit ListenerReady");
}

async fn send(addr: SocketAddr, request: String) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream.write_all(request.as_bytes()).await.expect("write");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read");
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .expect("status line");
    (status, text)
}

fn header(response: &str, name: &str) -> Option<String> {
    let head = response.split("\r\n\r\n").next().unwrap_or(response);
    head.lines().skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim().eq_ignore_ascii_case(name).then(|| value.trim().to_string())
    })
}

fn cookie_token(response: &str) -> Option<String> {
    let set_cookie = header(response, "set-cookie")?;
    let pair = set_cookie.split(';').next()?.trim();
    pair.strip_prefix("csrf_token=").map(String::from)
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "served CSRF flow keeps counter assertions in one scenario")]
async fn served_signed_csrf_reuses_on_safe_rotates_on_mutation_and_denies_before_handler() {
    let addr = ephemeral_addr();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let issuer = TokenIssuer::new("k1", b"csrf-session-signing-key-32bytes".to_vec());
    let jwt = issuer
        .issue(&TokenClaims {
            sub: String::from("alice"),
            purpose: String::from("access"),
            iat: now,
            exp: now + 600,
            auth_time: now,
            ..Default::default()
        })
        .expect("issued jwt");
    let auth = AuthRouter::new(vec![CredentialSource::Cookie])
        .with_issuer(issuer)
        .with_encrypted_cookies(1, [9u8; 32], &["session"]);
    let auth_for_factory = auth.clone();
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_for_invoker = Arc::clone(&calls);
    let (hooks, ready) = ready_hooks();
    let cancel = CancellationToken::new();
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Tcp(addr))
        .with_invoker(Arc::new(CountingInvoker { calls: calls_for_invoker }))
        .with_pipeline_factory(Arc::new(move || {
            Pipeline::new().with_auth(Box::new(RouterAuthHook::new(auth_for_factory.clone())))
        }))
        .with_csrf_cookie_issuance(CsrfCookieMode::Plain)
        .with_csrf_signing_key([7u8; 32])
        .with_csrf_token_ttl(120)
        .with_hooks(hooks)
        .with_cancellation(cancel.clone())
        .build()
        .expect("build");
    let server = tokio::spawn(async move { app.run().await });
    wait_ready(&ready).await;

    // 1. Safe request without a cookie mints a signed token with Max-Age=ttl.
    let (status, response) = send(
        addr,
        String::from("GET /safe HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert_eq!(status, 200, "{response}");
    let first = cookie_token(&response).expect("signed cookie issued");
    assert_eq!(first.len(), 80, "signed CSRF token shape: {first}");
    assert!(header(&response, "set-cookie").is_some_and(|v| v.contains("Max-Age=120")));
    assert_eq!(header(&response, "x-csrf-token").as_deref(), Some(first.as_str()));
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // 2. Safe request with a valid signed cookie reuses it without Set-Cookie.
    let (status, response) = send(
        addr,
        format!(
            "GET /safe HTTP/1.1\r\nHost: localhost\r\nCookie: session={jwt}; csrf_token={first}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(status, 200, "{response}");
    assert!(header(&response, "set-cookie").is_none(), "safe reuse emits no new cookie: {response}");
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    // 3. Cookie-authenticated mutation with valid signed token rotates and overwrites x-csrf-token.
    let (status, response) = send(
        addr,
        format!(
            "POST /mutate HTTP/1.1\r\nHost: localhost\r\nCookie: session={jwt}; csrf_token={first}\r\nx-csrf-token: {first}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(status, 200, "{response}");
    let second = cookie_token(&response).expect("rotation emits new cookie");
    assert_ne!(second, first, "mutation rotates nonce");
    assert_eq!(second.len(), 80);
    assert!(header(&response, "set-cookie").is_some_and(|v| v.contains("Max-Age=120")));
    assert_eq!(
        header(&response, "x-csrf-token").as_deref(),
        Some(second.as_str()),
        "response header must overwrite handler metadata with rotated token"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 3);

    // 4. Mismatched token on cookie-authenticated mutation fails before the handler.
    let (status, response) = send(
        addr,
        format!(
            "POST /mutate HTTP/1.1\r\nHost: localhost\r\nCookie: session={jwt}; csrf_token={first}\r\nx-csrf-token: {second}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(status, 403, "{response}");
    assert_eq!(calls.load(Ordering::SeqCst), 3, "handler not invoked on CSRF denial");

    // 5. Missing CSRF token on cookie-authenticated mutation also fails before the handler.
    let (status, response) = send(
        addr,
        format!(
            "POST /mutate HTTP/1.1\r\nHost: localhost\r\nCookie: session={jwt}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(status, 403, "{response}");
    assert_eq!(calls.load(Ordering::SeqCst), 3);

    // 6. Invalid signed cookie on a safe request emits a fresh token.
    let (status, response) = send(
        addr,
        format!(
            "GET /safe HTTP/1.1\r\nHost: localhost\r\nCookie: session={jwt}; csrf_token=deadbeef\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(status, 200, "{response}");
    let third = cookie_token(&response).expect("invalid cookie replaced");
    assert_ne!(third, first);
    assert_eq!(calls.load(Ordering::SeqCst), 4);

    cancel.cancel();
    let _ = server.await;
}
