//! Bridge `App::to_serverless`, explicit serverless timeout, validated
//! response constructors, and `RestRequest` convenience getters.

#![cfg(all(feature = "serverless", feature = "rest"))]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, DomainError, ErrorKind, OperationCall,
    OperationInvoker, OperationOutput,
};
use orion_facade::mux::{HttpProtocolAdapter, MatchPriority};
use orion_facade::respond;
use orion_facade::serverless::{ServerlessApp, ServerlessRequest};
use orion_facade::{AppBuilder, ProtocolMux, RestRouterInvoker, StartMode};

/// Adapter that serves `/ping` itself and declares route metadata, which
/// is the condition under which the not-found fallback is consulted.
#[derive(Debug)]
struct MetaAdapter;

impl HttpProtocolAdapter for MetaAdapter {
    fn name(&self) -> &'static str {
        "meta-only"
    }

    fn matches_http(&self, method: &str, path: &str, _upgrade: Option<&str>) -> MatchPriority {
        if method == "GET" && path == "/ping" {
            MatchPriority::Dedicated
        } else {
            MatchPriority::NoMatch
        }
    }

    fn routes_metadata(&self) -> &'static [(&'static str, &'static str)] {
        &[("GET", "/ping")]
    }

    fn handle_http(
        &self,
        _method: &str,
        _path: &str,
        _body: &[u8],
        _headers: &BTreeMap<String, String>,
        _invoker: Option<&dyn OperationInvoker>,
    ) -> Option<Result<orion_facade::mux::HttpAdapterResponse, DomainError>> {
        Some(Ok(orion_facade::mux::HttpAdapterResponse {
            status: 200,
            body: b"pong".to_vec(),
            headers: BTreeMap::new(),
        }))
    }
}

fn ping_invoker() -> RestRouterInvoker {
    RestRouterInvoker::new().get("/ping", |_req| Box::pin(async { Ok(respond::text(200, "pong")) }))
}

fn app_with_mux_and_not_found() -> orion_facade::App {
    let mut mux = ProtocolMux::new();
    mux.register_http(Box::new(MetaAdapter));
    AppBuilder::default()
        .with_mode(StartMode::Embedded)
        .with_mux(mux)
        .with_invoker(Arc::new(ping_invoker()))
        .with_not_found_handler(Arc::new(|_req| {
            (418, b"custom-not-found".to_vec(), BTreeMap::new())
        }))
        .build()
        .expect("embedded app builds")
}

#[tokio::test]
async fn bridge_carries_custom_not_found_policy() {
    let app = app_with_mux_and_not_found();
    let serverless = app.to_serverless().expect("bridge converts");
    let hit = serverless
        .handle(ServerlessRequest::new("GET", "/ping"))
        .await;
    assert_eq!(hit.status, 200);
    assert_eq!(hit.body, b"pong");
    let miss = serverless
        .handle(ServerlessRequest::new("GET", "/missing"))
        .await;
    assert_eq!(miss.status, 418, "custom not-found policy traveled through the bridge");
    assert_eq!(miss.body, b"custom-not-found");
}

#[tokio::test]
async fn bridge_without_invoker_reports_missing_code() {
    let app = AppBuilder::default()
        .with_mode(StartMode::Embedded)
        .build()
        .expect("embedded without invoker builds");
    let err = app.to_serverless().expect_err("no invoker to bridge");
    assert_eq!(err.code(), "APP_MISSING_DEPENDENCY");
}

#[tokio::test]
async fn bridge_embedded_with_invoker_converts() {
    let app = AppBuilder::default()
        .with_mode(StartMode::Embedded)
        .with_invoker(Arc::new(ping_invoker()))
        .build()
        .expect("embedded with invoker builds");
    let serverless = app.to_serverless().expect("bridge converts");
    let res = serverless.handle(ServerlessRequest::new("GET", "/ping")).await;
    assert_eq!(res.status, 200);
}

/// Invoker that records its call token and then waits briefly.
#[derive(Debug, Default)]
struct SlowInvoker {
    observed_token: Arc<Mutex<Option<CancellationToken>>>,
}

impl OperationInvoker for SlowInvoker {
    fn invoke<'a>(
        &'a self,
        ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        let slot = Arc::clone(&self.observed_token);
        let token = ctx.cancellation().clone();
        Box::pin(async move {
            *slot.lock().expect("token slot") = Some(token);
            tokio::time::sleep(Duration::from_millis(200)).await;
            Ok(respond::text(200, "slow"))
        })
    }
}

#[tokio::test]
async fn handle_with_timeout_expires_and_cancels_token() {
    let slow = Arc::new(SlowInvoker::default());
    let serverless = ServerlessApp::new(
        ProtocolMux::new(),
        std::sync::Arc::<SlowInvoker>::clone(&slow),
        Arc::new(orion_facade::Pipeline::new),
    );
    let err = serverless
        .handle_with_timeout(ServerlessRequest::new("GET", "/slow"), Some(Duration::from_millis(10)))
        .await
        .expect_err("deadline must expire");
    assert_eq!(err.kind(), ErrorKind::RequestTimeout);
    // Bounded polling on observable state (no fixed sleep as synchronization).
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        let token = slow.observed_token.lock().expect("token slot").clone();
        if token.is_some_and(|t| t.is_cancelled()) {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "token never observed cancellation");
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    // No deadline means unbounded; a generous deadline completes normally.
    let none_res = serverless
        .handle_with_timeout(ServerlessRequest::new("GET", "/slow"), None)
        .await
        .expect("no deadline completes");
    assert_eq!(none_res.status, 200);
    let ok_res = serverless
        .handle_with_timeout(ServerlessRequest::new("GET", "/slow"), Some(Duration::from_secs(5)))
        .await
        .expect("generous deadline completes");
    assert_eq!(ok_res.status, 200);
}

#[test]
fn respond_constructors_fix_status_payload_and_content_type() {
    let json = respond::json(201, &respond::JsonValue::Integer(42)).expect("finite serializes");
    assert_eq!(json.status, 201);
    assert_eq!(json.payload, b"42");
    assert_eq!(json.metadata.get("content-type").map(String::as_str), Some("application/json"));

    let text = respond::text(200, "ok");
    assert_eq!(text.payload, b"ok");
    assert_eq!(
        text.metadata.get("content-type").map(String::as_str),
        Some("text/plain; charset=utf-8")
    );

    let empty = respond::empty(204);
    assert_eq!(empty.status, 204);
    assert_eq!(empty.payload, Vec::<u8>::new());
    assert!(!empty.metadata.contains_key("content-type"));

    let nan = respond::json(200, &respond::JsonValue::Float(f64::NAN));
    assert_eq!(nan.expect_err("NaN cannot serialize").kind(), ErrorKind::Internal);
}

#[test]
fn respond_redirect_validates_like_the_table() {
    use orion_transport_rest::redirect::RedirectStatus;
    let ok = respond::redirect(RedirectStatus::TemporaryRedirect, "/next?x=1").expect("safe target");
    assert_eq!(ok.status, 307);
    assert_eq!(ok.metadata.get("location").map(String::as_str), Some("/next?x=1"));
    assert_eq!(ok.metadata.get("cache-control").map(String::as_str), Some("no-store"));

    for hostile in [
        "https://x/%0d%0a",
        "//evil.example/path",
        "/a#frag",
        "https://user@example.com/",
        "javascript:alert(1)",
        "/x?a=1&a=2",
        "/x?%zz=1",
    ] {
        let err = respond::redirect(RedirectStatus::TemporaryRedirect, hostile)
            .expect_err("hostile target must be rejected");
        assert_eq!(err.kind(), ErrorKind::InvalidInput, "target: {hostile}");
    }
    // Backslash path shapes are rejected by the shared validator (the
    // one place the Redirect hardening lands): browsers fold `/\` into a
    // protocol-relative authority.
    assert!(respond::redirect(RedirectStatus::TemporaryRedirect, "/\\evil.example").is_err());
}

#[test]
fn respond_download_sanitizes_filename() {
    let out = respond::attachment_response("a/b\"c.txt", b"%PDF-1.7 demo".to_vec());
    assert_eq!(out.status, 200);
    let disposition = out.metadata.get("content-disposition").expect("disposition");
    assert!(!disposition.contains('"') || disposition.matches('"').count() == 2, "{disposition}");
    assert!(!disposition.contains('\r') && !disposition.contains('\n'));
    assert!(disposition.contains('%'), "unsafe filename bytes are percent-encoded: {disposition}");
    let empty_name = respond::attachment_response("", b"x".to_vec());
    assert!(empty_name.metadata.contains_key("content-disposition"));
}

#[tokio::test]
async fn rest_request_getters_cover_defaults_cookie_and_json() {
    let captured: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&captured);
    let invoker = RestRouterInvoker::new().get("/items/:id", move |req| {
        let sink = Arc::clone(&sink);
        Box::pin(async move {
            let mut seen = sink.lock().expect("capture slot");
            seen.push(req.param_or("id", "none").to_string());
            seen.push(req.param_or("missing", "fallback").to_string());
            seen.push(req.query_or("tag", "plain").to_string());
            seen.push(req.header_or("x-custom", "absent").to_string());
            seen.push(req.cookie("session").unwrap_or("<none>").to_string());
            seen.push(req.cookie("bare").unwrap_or("<none>").to_string());
            seen.push(format!("{:?}", req.content_type()));
            seen.push(req.is_json().to_string());
            Ok(respond::text(200, "ok"))
        })
    });
    let app = AppBuilder::default()
        .with_mode(StartMode::Embedded)
        .with_invoker(Arc::new(invoker))
        .build()
        .expect("embedded app builds");
    let serverless = app.to_serverless().expect("bridge converts");
    let mut request = ServerlessRequest::new("GET", "/items/7?tag=gold");
    request.headers.insert(
        String::from("content-type"),
        String::from("application/vnd.x+json; charset=utf-8"),
    );
    request
        .headers
        .insert(String::from("cookie"), String::from("session=abc==; bare; theme=dark"));
    let res = serverless.handle(request).await;
    assert_eq!(res.status, 200);
    let seen = captured.lock().expect("capture slot");
    assert_eq!(
        seen.as_slice(),
        ["7", "fallback", "gold", "absent", "abc==", "", "Some(\"application/vnd.x+json\")", "true"]
    );
}

#[tokio::test]
async fn basic_auth_challenge_and_case_insensitive_scheme() {
    let router = Arc::new(
        orion_auth::AuthRouter::new(vec![orion_auth::CredentialSource::Basic])
            .with_basic_user("user", "pass")
            .with_basic_realm("api"),
    );
    let hook_router = orion_auth::AuthRouter::new(vec![orion_auth::CredentialSource::Basic])
        .with_basic_user("user", "pass")
        .with_basic_realm("api");
    let table = orion_facade::RouteTable::new()
        .group(
            "secure",
            orion_facade::route_policies::RoutePolicy::new().with_auth_modes(&["basic"]),
        )
        .route("/protected", "secure");
    let invoker = RestRouterInvoker::new()
        .get("/protected", |_req| Box::pin(async { Ok(respond::text(200, "secret")) }));
    let app = AppBuilder::default()
        .with_mode(StartMode::Embedded)
        .with_auth_router(router)
        .with_pipeline_factory(Arc::new(move || {
            orion_facade::Pipeline::new()
                .with_auth(Box::new(orion_facade::pipeline_auth::RouterAuthHook::new(
                    hook_router.clone(),
                )))
                .with_route_table(table.clone())
        }))
        .with_invoker(Arc::new(invoker))
        .build()
        .expect("embedded basic app builds");
    let serverless = app.to_serverless().expect("bridge converts");

    let mut wrong = ServerlessRequest::new("GET", "/protected");
    wrong.headers.insert(
        String::from("authorization"),
        String::from("basic dXNlcjp3cm9uZw=="),
    );
    let denied = serverless.handle(wrong).await;
    assert_eq!(denied.status, 401);
    assert_eq!(
        denied.headers.get("www-authenticate").map(String::as_str),
        Some("Basic realm=\"api\", charset=\"UTF-8\"")
    );
    assert_eq!(denied.headers.get("cache-control").map(String::as_str), Some("no-store"));

    let mut right = ServerlessRequest::new("GET", "/protected");
    right.headers.insert(
        String::from("authorization"),
        String::from("basic dXNlcjpwYXNz"),
    );
    let allowed = serverless.handle(right).await;
    assert_eq!(allowed.status, 200);
    assert_eq!(allowed.body, b"secret");
}

#[tokio::test]
async fn signed_csrf_roundtrip_through_bridge() {
    let invoker = RestRouterInvoker::new()
        .get("/ping", |_req| Box::pin(async { Ok(respond::text(200, "pong")) }))
        .post("/protected", |_req| Box::pin(async { Ok(respond::text(200, "done")) }));
    let app = AppBuilder::default()
        .with_mode(StartMode::Embedded)
        .with_csrf_signing_key([7u8; 32])
        .with_pipeline_factory(Arc::new(move || {
            orion_facade::Pipeline::new()
                .with_csrf_cookie_issuance(orion_security::CsrfCookieMode::Secure)
        }))
        .with_invoker(Arc::new(invoker))
        .build()
        .expect("embedded csrf app builds");
    let serverless = app.to_serverless().expect("bridge converts");

    // GET mints a signed token bound with Max-Age.
    let mut ping = ServerlessRequest::new("GET", "/ping");
    ping.headers.insert(String::from("host"), String::from("api.example.com"));
    let minted = serverless.handle(ping).await;
    assert_eq!(minted.status, 200);
    let set_cookie = minted.headers.get("set-cookie").expect("csrf cookie issued");
    assert!(set_cookie.contains("Max-Age=1800"), "{set_cookie}");
    let token = set_cookie
        .split(';')
        .next()
        .and_then(|pair| pair.strip_prefix("csrf_token="))
        .expect("token pair")
        .to_string();
    assert_eq!(token.len(), 80, "signed token is 80 hex chars");

    // POST with the minted pair passes.
    let mut ok_post = ServerlessRequest::new("POST", "/protected");
    ok_post.headers.insert(String::from("host"), String::from("api.example.com"));
    ok_post.headers.insert(String::from("cookie"), format!("csrf_token={token}"));
    ok_post.headers.insert(String::from("x-csrf-token"), token.clone());
    let allowed = serverless.handle(ok_post).await;
    assert_eq!(allowed.status, 200);

    // Tampered token fails the MAC check.
    let mut tampered = token.clone();
    let last = tampered.pop().expect("token non-empty");
    tampered.push(if last == '0' { '1' } else { '0' });
    let mut bad_post = ServerlessRequest::new("POST", "/protected");
    bad_post.headers.insert(String::from("host"), String::from("api.example.com"));
    bad_post.headers.insert(String::from("cookie"), format!("csrf_token={tampered}"));
    bad_post.headers.insert(String::from("x-csrf-token"), tampered);
    assert_eq!(serverless.handle(bad_post).await.status, 403);

    // Hostile Origin fails the origin layer even with a valid token.
    let mut hostile = ServerlessRequest::new("POST", "/protected");
    hostile.headers.insert(String::from("host"), String::from("api.example.com"));
    hostile.headers.insert(String::from("origin"), String::from("https://evil.example"));
    hostile.headers.insert(String::from("cookie"), format!("csrf_token={token}"));
    hostile.headers.insert(String::from("x-csrf-token"), token);
    assert_eq!(serverless.handle(hostile).await.status, 403);
}

/// Adapter that only wins with both the `h3` upgrade token and a header
/// condition, exercising the mux selection wiring.
#[derive(Debug)]
struct DeepAdapter;

impl HttpProtocolAdapter for DeepAdapter {
    fn name(&self) -> &'static str {
        "deep"
    }

    fn matches_http(&self, _method: &str, path: &str, upgrade: Option<&str>) -> MatchPriority {
        if path == "/deep" && upgrade == Some("h3") {
            MatchPriority::Dedicated
        } else {
            MatchPriority::NoMatch
        }
    }

    fn matches_http_headers(&self, headers: &BTreeMap<String, String>) -> bool {
        headers.get("x-mode").map(String::as_str) == Some("deep")
    }

    fn handle_http(
        &self,
        _method: &str,
        _path: &str,
        _body: &[u8],
        _headers: &BTreeMap<String, String>,
        _invoker: Option<&dyn OperationInvoker>,
    ) -> Option<Result<orion_facade::mux::HttpAdapterResponse, DomainError>> {
        Some(Ok(orion_facade::mux::HttpAdapterResponse {
            status: 200,
            body: b"adapter".to_vec(),
            headers: BTreeMap::new(),
        }))
    }
}

#[tokio::test]
async fn adapter_selection_requires_upgrade_and_headers() {
    let mut mux = ProtocolMux::new();
    mux.register_http(Box::new(DeepAdapter));
    let app = AppBuilder::default()
        .with_mode(StartMode::Embedded)
        .with_mux(mux)
        .with_invoker(Arc::new(ping_invoker()))
        .build()
        .expect("embedded adapter app builds");
    let serverless = app.to_serverless().expect("bridge converts");

    let mut both = ServerlessRequest::new("GET", "/deep");
    both.headers.insert(String::from("upgrade"), String::from("h3"));
    both.headers.insert(String::from("x-mode"), String::from("deep"));
    let hit = serverless.handle(both).await;
    assert_eq!(hit.status, 200);
    assert_eq!(hit.body, b"adapter");

    let mut no_header = ServerlessRequest::new("GET", "/deep");
    no_header.headers.insert(String::from("upgrade"), String::from("h3"));
    assert_eq!(serverless.handle(no_header).await.status, 404);

    let mut no_upgrade = ServerlessRequest::new("GET", "/deep");
    no_upgrade.headers.insert(String::from("x-mode"), String::from("deep"));
    assert_eq!(serverless.handle(no_upgrade).await.status, 404);
}

#[tokio::test]
async fn deprecation_notice_emits_rfc_headers_per_route() {
    let notice = orion_transport_rest::versioning::DeprecationNotice::new(1_800_000_000, 1_900_000_000)
        .with_documentation("https://docs.example.com/old")
        .with_successor("/new");
    let table = orion_facade::RouteTable::new()
        .group(
            "old",
            orion_facade::route_policies::RoutePolicy::new().with_deprecation(notice),
        )
        .route("/old", "old");
    let invoker = RestRouterInvoker::new()
        .get("/old", |_req| Box::pin(async { Ok(respond::text(200, "legacy")) }));
    let app = AppBuilder::default()
        .with_mode(StartMode::Embedded)
        .with_pipeline_factory(Arc::new(move || {
            orion_facade::Pipeline::new().with_route_table(table.clone())
        }))
        .with_invoker(Arc::new(invoker))
        .build()
        .expect("embedded deprecation app builds");
    let serverless = app.to_serverless().expect("bridge converts");
    let res = serverless.handle(ServerlessRequest::new("GET", "/old")).await;
    assert_eq!(res.status, 200);
    assert_eq!(res.headers.get("deprecation").map(String::as_str), Some("@1800000000"));
    assert_eq!(
        res.headers.get("sunset").map(String::as_str),
        Some("Sun, 17 Mar 2030 17:46:40 GMT")
    );
    let link = res.headers.get("link").expect("link header");
    assert!(link.contains("rel=\"deprecation\""), "{link}");
    assert!(link.contains("rel=\"successor-version\""), "{link}");
}



