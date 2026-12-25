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
