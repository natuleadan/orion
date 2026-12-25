//! CSRF builder posture gate and internal metadata stripping.

#![cfg(all(feature = "serverless", feature = "rest"))]

use std::sync::Arc;

use orion_facade::respond;
use orion_facade::serverless::ServerlessRequest;
use orion_facade::{AppBuilder, RestRouterInvoker, StartMode};

#[test]
fn builder_csrf_issuance_requires_key_or_opt_out() {
    fn fresh_invoker() -> RestRouterInvoker {
        RestRouterInvoker::new().get("/ping", |_req| Box::pin(async { Ok(respond::text(200, "pong")) }))
    }
    let keyless = AppBuilder::default()
        .with_mode(StartMode::Embedded)
        .with_csrf_cookie_issuance(orion_security::CsrfCookieMode::Secure)
        .with_invoker(Arc::new(fresh_invoker()))
        .build();
    let err = keyless.expect_err("keyless issuance must fail build");
    assert_eq!(err.code(), "CSRF_SIGNING_KEY_REQUIRED", "{err:?}");

    let unsigned = AppBuilder::default()
        .with_mode(StartMode::Embedded)
        .with_csrf_cookie_issuance(orion_security::CsrfCookieMode::Plain)
        .with_unsigned_csrf_tokens()
        .with_invoker(Arc::new(fresh_invoker()))
        .build();
    assert!(unsigned.is_ok(), "explicit opt-out builds without a key: {unsigned:?}");

    let signed = AppBuilder::default()
        .with_mode(StartMode::Embedded)
        .with_csrf_cookie_issuance(orion_security::CsrfCookieMode::Secure)
        .with_csrf_signing_key([7u8; 32])
        .with_invoker(Arc::new(fresh_invoker()))
        .build();
    assert!(signed.is_ok(), "configured key builds signed: {signed:?}");
}

#[tokio::test]
async fn serverless_finish_strips_internal_early_hints_metadata() {
    let invoker = RestRouterInvoker::new().get("/crafted", |_req| {
        Box::pin(async {
            let mut out = respond::text(200, "ok");
            out.metadata.insert(String::from("X-Orion-Early-Hints"), String::from("</evil.css>; rel=preload"));
            Ok(out)
        })
    });
    let app = AppBuilder::default()
        .with_mode(StartMode::Embedded)
        .with_invoker(Arc::new(invoker))
        .build()
        .expect("embedded app builds");
    let serverless = app.to_serverless().expect("bridge converts");
    let mut request = ServerlessRequest::new("GET", "/crafted");
    request.headers.insert(String::from("host"), String::from("api.example.com"));
    let response = serverless.handle(request).await;
    assert_eq!(response.status, 200);
    assert!(
        !response.headers.keys().any(|key| key.eq_ignore_ascii_case("x-orion-early-hints")),
        "internal hints key must never leak as a header: {:?}",
        response.headers
    );
}

fn csrf_invoker() -> RestRouterInvoker {
    RestRouterInvoker::new()
        .get("/ping", |_req| Box::pin(async { Ok(respond::text(200, "pong")) }))
        .post("/protected", |_req| Box::pin(async { Ok(respond::text(200, "done")) }))
}

#[tokio::test]
async fn pipeline_without_key_or_opt_out_rejects_mutations() {
    let gated = AppBuilder::default()
        .with_mode(StartMode::Embedded)
        .with_pipeline_factory(Arc::new(|| {
            orion_facade::Pipeline::new().with_csrf_cookie_issuance(orion_security::CsrfCookieMode::Plain)
        }))
        .with_invoker(Arc::new(csrf_invoker()))
        .build()
        .expect("pipeline-level app builds")
        .to_serverless()
        .expect("bridge converts");
    let mut post = ServerlessRequest::new("POST", "/protected");
    post.headers.insert(String::from("host"), String::from("api.example.com"));
    post.headers.insert(String::from("cookie"), String::from("csrf_token=0123456789abcdef0123456789abcdef"));
    post.headers.insert(String::from("x-csrf-token"), String::from("0123456789abcdef0123456789abcdef"));
    let rejected = gated.handle(post).await;
    assert_ne!(rejected.status, 200, "keyless pipeline without opt-out must fail closed");
    let body = String::from_utf8_lossy(&rejected.body).into_owned();
    assert!(body.contains("CSRF_SIGNING_KEY_REQUIRED"), "{body}");

    let opted_out = AppBuilder::default()
        .with_mode(StartMode::Embedded)
        .with_pipeline_factory(Arc::new(|| {
            orion_facade::Pipeline::new()
                .with_csrf_cookie_issuance(orion_security::CsrfCookieMode::Plain)
                .with_unsigned_csrf_tokens()
        }))
        .with_invoker(Arc::new(csrf_invoker()))
        .build()
        .expect("opt-out pipeline builds")
        .to_serverless()
        .expect("bridge converts");
    let mut ping = ServerlessRequest::new("GET", "/ping");
    ping.headers.insert(String::from("host"), String::from("api.example.com"));
    let minted = opted_out.handle(ping).await;
    let cookie = minted.headers.get("set-cookie").expect("unsigned token minted").clone();
    let token = cookie.split("csrf_token=").nth(1).and_then(|rest| rest.split(';').next()).expect("token value").to_string();
    let mut accepted = ServerlessRequest::new("POST", "/protected");
    accepted.headers.insert(String::from("host"), String::from("api.example.com"));
    accepted.headers.insert(String::from("cookie"), format!("csrf_token={token}"));
    accepted.headers.insert(String::from("x-csrf-token"), token);
    let response = opted_out.handle(accepted).await;
    assert_eq!(response.status, 200, "unsigned opt-out path accepts its own token");
}

#[tokio::test]
async fn builder_csrf_token_ttl_reaches_the_cookie() {
    let app = AppBuilder::default()
        .with_mode(StartMode::Embedded)
        .with_csrf_cookie_issuance(orion_security::CsrfCookieMode::Secure)
        .with_csrf_signing_key([7u8; 32])
        .with_csrf_token_ttl(60)
        .with_invoker(Arc::new(csrf_invoker()))
        .build()
        .expect("signed app builds")
        .to_serverless()
        .expect("bridge converts");
    let mut ping = ServerlessRequest::new("GET", "/ping");
    ping.headers.insert(String::from("host"), String::from("api.example.com"));
    let minted = app.handle(ping).await;
    let cookie = minted.headers.get("set-cookie").expect("signed cookie issued").clone();
    assert!(cookie.contains("Max-Age=60"), "builder TTL reaches the cookie: {cookie}");
}

#[tokio::test]
async fn builder_same_site_choice_reaches_the_cookie() {
    let app = AppBuilder::default()
        .with_mode(StartMode::Embedded)
        .with_csrf_cookie_issuance(orion_security::CsrfCookieMode::Plain)
        .with_unsigned_csrf_tokens()
        .with_csrf_cookie_same_site(orion_security::CsrfSameSite::Lax)
        .with_invoker(Arc::new(csrf_invoker()))
        .build()
        .expect("lax app builds")
        .to_serverless()
        .expect("bridge converts");
    let mut ping = ServerlessRequest::new("GET", "/ping");
    ping.headers.insert(String::from("host"), String::from("api.example.com"));
    let minted = app.handle(ping).await;
    let cookie = minted.headers.get("set-cookie").expect("cookie issued").clone();
    assert!(cookie.contains("SameSite=Lax"), "{cookie}");
    assert!(!cookie.contains("SameSite=Strict"), "{cookie}");
}
