//! Middleware II serverless surfaces: auth challenges, strict request
//! ids, response-time headers, and pre-dispatch rewrites.

#![cfg(all(feature = "serverless", feature = "rest"))]

use std::collections::BTreeMap;
use std::sync::Arc;

use orion_facade::respond;
use orion_facade::serverless::ServerlessRequest;
use orion_facade::{AppBuilder, RestRouterInvoker, StartMode};

#[tokio::test]
async fn bearer_challenge_mode_and_lowercase_scheme() {
    let issuer = || {
        orion_auth::TokenIssuer::new("k1", b"challenge-test-secret-0123456789")
    };
    let access = issuer()
        .issue(&orion_auth::TokenClaims {
            sub: String::from("user-b"),
            purpose: String::from("access"),
            iat: 0,
            exp: 4_000_000_000,
            ..Default::default()
        })
        .expect("issue access token");
    let router = Arc::new(
        orion_auth::AuthRouter::new(vec![orion_auth::CredentialSource::Bearer]).with_issuer(issuer()),
    );
    let hook_router = orion_auth::AuthRouter::new(vec![orion_auth::CredentialSource::Bearer]).with_issuer(issuer());
    let table = orion_facade::RouteTable::new()
        .group(
            "secure",
            orion_facade::route_policies::RoutePolicy::new().with_auth_modes(&["bearer"]),
        )
        .route("/protected", "secure");
    let invoker = RestRouterInvoker::new()
        .get("/protected", |_req| Box::pin(async { Ok(respond::text(200, "secret")) }));
    let app = AppBuilder::default()
        .with_mode(StartMode::Embedded)
        .with_auth_router(router)
        .with_auth_challenge_mode(orion_facade::AuthChallengeMode::BearerRealm)
        .with_pipeline_factory(Arc::new(move || {
            orion_facade::Pipeline::new()
                .with_auth(Box::new(orion_facade::pipeline_auth::RouterAuthHook::new(
                    hook_router.clone(),
                )))
                .with_route_table(table.clone())
        }))
        .with_invoker(Arc::new(invoker))
        .build()
        .expect("embedded bearer app builds");
    let serverless = app.to_serverless().expect("bridge converts");

    let mut wrong = ServerlessRequest::new("GET", "/protected");
    wrong.headers.insert(String::from("authorization"), String::from("Bearer wrong-token"));
    let denied = serverless.handle(wrong).await;
    assert_eq!(denied.status, 401);
    assert_eq!(
        denied.headers.get("www-authenticate").map(String::as_str),
        Some("Bearer realm=\"Restricted\", error=\"invalid_token\""),
        "Bearer mode challenges on presented-but-invalid credentials (RFC 6750)"
    );
    assert_eq!(denied.headers.get("cache-control").map(String::as_str), Some("no-store"));
    assert_eq!(denied.headers.get("vary").map(String::as_str), Some("Authorization"));

    let anonymous = serverless.handle(ServerlessRequest::new("GET", "/protected")).await;
    assert_eq!(anonymous.status, 401);
    assert_eq!(
        anonymous.headers.get("www-authenticate").map(String::as_str),
        Some("Bearer realm=\"Restricted\""),
        "Bearer mode challenges even without presented credentials"
    );

    let mut lower = ServerlessRequest::new("GET", "/protected");
    lower.headers.insert(
        String::from("authorization"),
        format!("bearer {access}"),
    );
    let allowed = serverless.handle(lower).await;
    assert_eq!(allowed.status, 200, "lowercase bearer scheme must authenticate, not go anonymous");
    assert_eq!(allowed.body, b"secret");
}

#[derive(Debug)]
struct CorrelationSpy {
    seen: Arc<std::sync::Mutex<Vec<[u8; 16]>>>,
}

impl orion_contracts::OperationInvoker for CorrelationSpy {
    fn invoke<'a>(
        &'a self,
        ctx: &'a orion_contracts::CallContext,
        _call: orion_contracts::OperationCall,
    ) -> orion_contracts::BoxFuture<'a, Result<orion_contracts::OperationOutput, orion_contracts::DomainError>> {
        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(ctx.correlation_id().get().as_bytes());
        self.seen.lock().expect("seen lock").push(bytes);
        Box::pin(async {
            Ok(orion_contracts::OperationOutput {
                status: 200,
                payload: b"ok".to_vec(),
                metadata: std::collections::BTreeMap::new(),
            })
        })
    }
}

#[tokio::test]
async fn strict_request_id_mode_mints_once_and_derives_correlation() {
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let app = AppBuilder::default()
        .with_mode(StartMode::Embedded)
        .with_request_id_mode(orion_facade::RequestIdMode::Strict)
        .with_invoker(Arc::new(CorrelationSpy {
            seen: Arc::clone(&seen),
        }))
        .build()
        .expect("embedded strict app builds");
    let serverless = app.to_serverless().expect("bridge converts");

    let first = serverless.handle(ServerlessRequest::new("GET", "/ping")).await;
    let first_id = first.headers.get("x-request-id").expect("generated id").clone();
    assert_eq!(first_id.len(), 32, "minted id is 32 hex chars: {first_id}");
    assert!(first_id.bytes().all(|b| b.is_ascii_hexdigit()), "minted id charset: {first_id}");

    let second = serverless.handle(ServerlessRequest::new("GET", "/ping")).await;
    let second_id = second.headers.get("x-request-id").expect("second id").clone();
    assert_ne!(first_id, second_id, "identical requests must not share a minted id");

    let mut hostile = ServerlessRequest::new("GET", "/ping");
    hostile.headers.insert(String::from("x-request-id"), String::from("bad\u{1}id"));
    let regenerated = serverless.handle(hostile).await;
    let regenerated_id = regenerated.headers.get("x-request-id").expect("regenerated id");
    assert_ne!(regenerated_id, "bad\u{1}id");
    assert!(regenerated_id.bytes().all(|b| (0x21..=0x7e).contains(&b)));

    let mut overlong = ServerlessRequest::new("GET", "/ping");
    overlong.headers.insert(String::from("x-request-id"), "a".repeat(200));
    let capped = serverless.handle(overlong).await;
    assert_eq!(capped.headers.get("x-request-id").expect("capped id").len(), 32);

    let honored = "550e8400-e29b-41d4-a716-446655440000";
    let mut valid = ServerlessRequest::new("GET", "/ping");
    valid.headers.insert(String::from("x-request-id"), String::from(honored));
    let accepted = serverless.handle(valid).await;
    assert_eq!(accepted.headers.get("x-request-id").map(String::as_str), Some(honored));

    let recorded = seen.lock().expect("seen lock").clone();
    let digest = orion_crypto::sha256(honored.as_bytes());
    let mut expected = [0u8; 16];
    expected.copy_from_slice(&digest[..16]);
    assert!(
        recorded.contains(&expected),
        "strict correlation must derive from the honored id: {recorded:?}"
    );
}

#[derive(Debug)]
struct PresetHeaderInvoker;

impl orion_contracts::OperationInvoker for PresetHeaderInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a orion_contracts::CallContext,
        _call: orion_contracts::OperationCall,
    ) -> orion_contracts::BoxFuture<'a, Result<orion_contracts::OperationOutput, orion_contracts::DomainError>> {
        Box::pin(async {
            Ok(orion_contracts::OperationOutput {
                status: 200,
                payload: b"ok".to_vec(),
                metadata: BTreeMap::from([(
                    String::from("x-response-time"),
                    String::from("99ms"),
                )]),
            })
        })
    }
}

#[tokio::test]
async fn response_time_header_modes_and_handler_precedence() {
    // Default: no header.
    let app = AppBuilder::default()
        .with_mode(StartMode::Embedded)
        .with_invoker(Arc::new(PresetHeaderInvoker))
        .build()
        .expect("default app builds");
    let serverless = app.to_serverless().expect("bridge converts");
    let plain = serverless.handle(ServerlessRequest::new("GET", "/ping")).await;
    assert_eq!(plain.headers.get("x-response-time").map(String::as_str), Some("99ms"), "handler-set header untouched in Off mode");
    assert!(!plain.headers.contains_key("server-timing"));

    // XResponseTime without handler preset: generated integer-ms value.
    let app = AppBuilder::default()
        .with_mode(StartMode::Embedded)
        .with_response_time_header(orion_facade::observability::ResponseTimeHeaderMode::XResponseTime)
        .with_invoker(Arc::new(CorrelationSpy {
            seen: Arc::new(std::sync::Mutex::new(Vec::new())),
        }))
        .build()
        .expect("x-response-time app builds");
    let serverless = app.to_serverless().expect("bridge converts");
    let timed = serverless.handle(ServerlessRequest::new("GET", "/ping")).await;
    let value = timed.headers.get("x-response-time").expect("generated header");
    assert!(value.ends_with("ms"), "integer ms format: {value}");
    assert!(value[..value.len() - 2].bytes().all(|b| b.is_ascii_digit()), "integer ms digits: {value}");

    // ServerTiming mode.
    let app = AppBuilder::default()
        .with_mode(StartMode::Embedded)
        .with_response_time_header(orion_facade::observability::ResponseTimeHeaderMode::ServerTiming)
        .with_invoker(Arc::new(CorrelationSpy {
            seen: Arc::new(std::sync::Mutex::new(Vec::new())),
        }))
        .build()
        .expect("server-timing app builds");
    let serverless = app.to_serverless().expect("bridge converts");
    let timed = serverless.handle(ServerlessRequest::new("GET", "/ping")).await;
    let value = timed.headers.get("server-timing").expect("server-timing header");
    assert!(value.starts_with("total;dur="), "server-timing format: {value}");
    assert!(!timed.headers.contains_key("x-response-time"));
}

#[tokio::test]
async fn response_time_handler_value_wins_over_generated() {
    let app = AppBuilder::default()
        .with_mode(StartMode::Embedded)
        .with_response_time_header(orion_facade::observability::ResponseTimeHeaderMode::XResponseTime)
        .with_invoker(Arc::new(PresetHeaderInvoker))
        .build()
        .expect("app builds");
    let serverless = app.to_serverless().expect("bridge converts");
    let res = serverless.handle(ServerlessRequest::new("GET", "/ping")).await;
    assert_eq!(
        res.headers.get("x-response-time").map(String::as_str),
        Some("99ms"),
        "handler-set value must win over the generated one"
    );
}

#[derive(Debug)]
struct DenyAllGuardForRewrite;

impl orion_facade::RouteGuard for DenyAllGuardForRewrite {
    fn authorize(
        &self,
        _subject: Option<&str>,
        _permission: &str,
    ) -> Result<(), orion_contracts::DomainError> {
        Err(orion_contracts::DomainError::new(
            orion_contracts::ErrorKind::Forbidden,
            "TEST_GUARD_DENY",
            "denied by guard",
        ))
    }
}

#[tokio::test]
async fn rewrite_applies_before_routing_and_guard() {
    let mut rewrites = orion_transport_rest::rewrite::RewriteTable::new();
    rewrites.insert("/old", "/new").expect("rewrite rule");
    let table = orion_facade::RouteTable::new()
        .group(
            "secure",
            orion_facade::route_policies::RoutePolicy::new().with_guards(&["deny-new"]),
        )
        .route("/new", "secure");
    let invoker = RestRouterInvoker::new()
        .get("/new", |_req| Box::pin(async { Ok(respond::text(200, "new-handler")) }));
    let app = AppBuilder::default()
        .with_mode(StartMode::Embedded)
        .with_rewrites(rewrites)
        .with_pipeline_factory(Arc::new(move || {
            orion_facade::Pipeline::new()
                .with_named_guard("deny-new", Arc::new(DenyAllGuardForRewrite))
                .with_route_table(table.clone())
        }))
        .with_invoker(Arc::new(invoker))
        .build()
        .expect("embedded rewrite app builds");
    let serverless = app.to_serverless().expect("bridge converts");

    let rewritten = serverless.handle(ServerlessRequest::new("GET", "/old")).await;
    assert_eq!(rewritten.status, 403, "guard on the target route must see the rewritten path");
    assert!(!rewritten.headers.contains_key("location"), "rewrite is internal, no redirect");
}

#[tokio::test]
async fn rewrite_serves_target_handler_without_redirect() {
    let mut rewrites = orion_transport_rest::rewrite::RewriteTable::new();
    rewrites.insert("/old", "/new").expect("rewrite rule");
    let invoker = RestRouterInvoker::new()
        .get("/new", |_req| Box::pin(async { Ok(respond::text(200, "new-handler")) }));
    let app = AppBuilder::default()
        .with_mode(StartMode::Embedded)
        .with_rewrites(rewrites)
        .with_invoker(Arc::new(invoker))
        .build()
        .expect("embedded rewrite app builds");
    let serverless = app.to_serverless().expect("bridge converts");
    let res = serverless.handle(ServerlessRequest::new("GET", "/old")).await;
    assert_eq!(res.status, 200);
    assert_eq!(res.body, b"new-handler");
    assert!(!res.headers.contains_key("location"));
}

#[tokio::test]
async fn rfc6750_malformed_is_400_and_presented_invalid_carries_error_param() {
    let issuer = || orion_auth::TokenIssuer::new("k1", b"challenge-test-secret-0123456789");
    let build = |mode: orion_facade::AuthChallengeMode| {
        let router = Arc::new(
            orion_auth::AuthRouter::new(vec![orion_auth::CredentialSource::Bearer]).with_issuer(issuer()),
        );
        let hook_router = orion_auth::AuthRouter::new(vec![orion_auth::CredentialSource::Bearer]).with_issuer(issuer());
        let table = orion_facade::RouteTable::new()
            .group(
                "secure",
                orion_facade::route_policies::RoutePolicy::new().with_auth_modes(&["bearer"]),
            )
            .route("/protected", "secure");
        let invoker = RestRouterInvoker::new()
            .get("/protected", |_req| Box::pin(async { Ok(respond::text(200, "secret")) }));
        AppBuilder::default()
            .with_mode(StartMode::Embedded)
            .with_auth_router(router)
            .with_auth_challenge_mode(mode)
            .with_pipeline_factory(Arc::new(move || {
                orion_facade::Pipeline::new()
                    .with_auth(Box::new(orion_facade::pipeline_auth::RouterAuthHook::new(
                        hook_router.clone(),
                    )))
                    .with_auth_challenge_mode(mode)
                    .with_route_table(table.clone())
            }))
            .with_invoker(Arc::new(invoker))
            .build()
            .expect("embedded app builds")
            .to_serverless()
            .expect("bridge converts")
    };

    let bearer_app = build(orion_facade::AuthChallengeMode::BearerRealm);
    let mut malformed = ServerlessRequest::new("GET", "/protected");
    malformed.headers.insert(String::from("authorization"), String::from("Bearer"));
    let res = bearer_app.handle(malformed).await;
    assert_eq!(res.status, 400, "tokenless Bearer is a malformed request: {}", String::from_utf8_lossy(&res.body));

    let mut invalid = ServerlessRequest::new("GET", "/protected");
    invalid.headers.insert(String::from("authorization"), String::from("Bearer wrong-token"));
    let res = bearer_app.handle(invalid).await;
    assert_eq!(res.status, 401);
    let challenge = res.headers.get("www-authenticate").map_or("", String::as_str);
    assert!(challenge.contains("error=\"invalid_token\""), "presented-invalid carries error param: {challenge}");

    let presented_app = build(orion_facade::AuthChallengeMode::PresentedBasicOnly);
    let mut malformed = ServerlessRequest::new("GET", "/protected");
    malformed.headers.insert(String::from("authorization"), String::from("Bearer"));
    let res = presented_app.handle(malformed).await;
    assert_eq!(res.status, 401, "legacy mode never synthesizes a 400: {}", String::from_utf8_lossy(&res.body));
}
