#![cfg(all(feature = "resilience", feature = "rest"))]
#![allow(missing_docs, reason = "integration test")]

use std::collections::BTreeMap;

use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, OperationCall,
    OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency, TenantScope, Uuid,
};
use orion_facade::pipeline::{Pipeline, PipelineRequest};
use orion_facade::route_policies::{RoutePolicy, RouteTable};
use orion_security::{CorsPolicy, CredentialsMode};

#[derive(Debug)]
struct OkInvoker;

impl OperationInvoker for OkInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async {
            Ok(OperationOutput { status: 200, payload: b"ok".to_vec(), metadata: BTreeMap::new() })
        })
    }
}

fn context() -> CallContext {
    CallContext::new(
        TenantScope::Tenant(Uuid::from_bytes([2; 16])),
        CorrelationId::new(Uuid::from_bytes([6; 16])),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Authenticated,
    )
}

fn cors(origin: &str) -> CorsPolicy {
    CorsPolicy::new([origin], CredentialsMode::Omit).expect("cors policy")
}

async fn invoke_get(pipeline: &mut Pipeline, path: &str, origin: Option<&str>) -> Result<OperationOutput, DomainError> {
    let ctx = context();
    let headers = origin.map_or_else(BTreeMap::new, |value| {
        BTreeMap::from([(String::from("origin"), String::from(value))])
    });
    let call = OperationCall { operation: String::from("op"), payload: Vec::new(), metadata: BTreeMap::new() };
    pipeline.invoke(PipelineRequest::new(&ctx, &call, &OkInvoker, &headers, "GET", path)).await
}

#[tokio::test]
async fn cors_and_csp_groups_apply_per_prefix_matrix() {
    let table = RouteTable::new()
        .group(
            "api",
            RoutePolicy::new()
                .with_cors(cors("https://api.example.com"))
                .with_csp("default-src 'self'"),
        )
        .route("/api", "api")
        .route_with_policy(
            "/web",
            RoutePolicy::new()
                .with_cors(cors("https://web.example.com"))
                .with_csp("default-src 'none'"),
        );
    let mut pipeline = Pipeline::new().with_route_table(table);

    let api_out = invoke_get(&mut pipeline, "/api/items", Some("https://api.example.com"))
        .await
        .expect("api group allows its origin");
    assert_eq!(
        api_out.metadata.get("access-control-allow-origin").map(String::as_str),
        Some("https://api.example.com")
    );
    assert_eq!(
        api_out.metadata.get("content-security-policy").map(String::as_str),
        Some("default-src 'self'")
    );

    let web_out = invoke_get(&mut pipeline, "/web/page", Some("https://web.example.com"))
        .await
        .expect("web group allows its origin");
    assert_eq!(
        web_out.metadata.get("access-control-allow-origin").map(String::as_str),
        Some("https://web.example.com")
    );
    assert_eq!(
        web_out.metadata.get("content-security-policy").map(String::as_str),
        Some("default-src 'none'")
    );

    let denied = invoke_get(&mut pipeline, "/api/items", Some("https://evil.example.com")).await;
    assert!(denied.is_err(), "api group must reject foreign origins");

    let ungrouped = invoke_get(&mut pipeline, "/other", Some("https://api.example.com"))
        .await
        .expect("ungrouped path passes without group policy");
    assert!(!ungrouped.metadata.contains_key("access-control-allow-origin"));
    assert!(!ungrouped.metadata.contains_key("content-security-policy"));
}

#[tokio::test]
async fn cors_preflight_resolves_through_policy_groups() {
    let table = RouteTable::new().route_with_policy(
        "/api",
        RoutePolicy::new().with_cors(cors("https://api.example.com")),
    );
    let mut pipeline = Pipeline::new().with_route_table(table);
    let ctx = context();
    let headers = BTreeMap::from([
        (String::from("origin"), String::from("https://api.example.com")),
        (String::from("access-control-request-method"), String::from("GET")),
    ]);
    let call = OperationCall { operation: String::from("op"), payload: Vec::new(), metadata: BTreeMap::new() };
    let out = pipeline
        .invoke(PipelineRequest::new(&ctx, &call, &OkInvoker, &headers, "OPTIONS", "/api/items"))
        .await
        .expect("preflight through group policy");
    assert_eq!(out.status, 204);
    assert_eq!(
        out.metadata.get("access-control-allow-origin").map(String::as_str),
        Some("https://api.example.com")
    );
}


#[derive(Debug)]
struct SubjectEcho {
    seen: std::sync::Arc<std::sync::Mutex<Option<String>>>
}

impl OperationInvoker for SubjectEcho {
    fn invoke<'a>(
        &'a self,
        ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            *self.seen.lock().expect("seen lock") = ctx.authenticated_subject().map(String::from);
            Ok(OperationOutput { status: 200, payload: b"ok".to_vec(), metadata: BTreeMap::new() })
        })
    }
}

fn jwt_claims(now: u64) -> orion_auth::TokenClaims {
    orion_auth::TokenClaims {
        sub: String::from("route-user"),
        purpose: String::from("access"),
        iat: now,
        exp: now + 600,
        auth_time: now,
        iss: None,
        aud: None,
        nbf: None,
        tenant_id: Some(String::from("tenant-1")),
        roles: vec![String::from("reader")],
    }
}

#[tokio::test]
async fn per_route_jwt_issuer_with_rotation_authenticates_route() {
    use std::time::{SystemTime, UNIX_EPOCH};

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let old_issuer = orion_auth::TokenIssuer::new("route-k", b"route-old".to_vec());
    let token = old_issuer.issue(&jwt_claims(now)).expect("issue with previous secret");
    let issuer = std::sync::Arc::new(
        orion_auth::TokenIssuer::new("route-k", b"route-new".to_vec())
            .with_previous_secret(b"route-old".to_vec(), now + 300),
    );
    let table = RouteTable::new().route_with_policy(
        "/secure",
        RoutePolicy::new().with_jwt_issuer(issuer),
    );
    let seen = std::sync::Arc::new(std::sync::Mutex::new(None));
    let echo = SubjectEcho {
        seen: std::sync::Arc::clone(&seen),
    };
    let mut pipeline = Pipeline::new().with_route_table(table);
    let ctx = context();
    let headers = BTreeMap::from([(String::from("authorization"), format!("Bearer {token}"))]);
    let call = OperationCall { operation: String::from("op"), payload: Vec::new(), metadata: BTreeMap::new() };
    let out = pipeline
        .invoke(PipelineRequest::new(&ctx, &call, &echo, &headers, "GET", "/secure/data"))
        .await
        .expect("rotated token authenticates the route");
    assert_eq!(out.status, 200);
    assert_eq!(seen.lock().expect("seen lock").as_deref(), Some("route-user"));

    let expired_grace = std::sync::Arc::new(
        orion_auth::TokenIssuer::new("route-k", b"route-new".to_vec())
            .with_previous_secret(b"route-old".to_vec(), now.saturating_sub(10)),
    );
    let table = RouteTable::new().route_with_policy(
        "/secure",
        RoutePolicy::new().with_jwt_issuer(expired_grace),
    );
    let mut pipeline = Pipeline::new().with_route_table(table);
    let rejected = pipeline
        .invoke(PipelineRequest::new(&ctx, &call, &echo, &headers, "GET", "/secure/data"))
        .await
        .expect_err("token stops verifying after the grace window");
    assert_eq!(rejected.kind(), orion_contracts::ErrorKind::Unauthorized);
}

#[derive(Debug)]
struct SleepyInvoker;

impl OperationInvoker for SleepyInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async {
            tokio::time::sleep(std::time::Duration::from_millis(30)).await;
            Ok(OperationOutput { status: 200, payload: b"ok".to_vec(), metadata: BTreeMap::new() })
        })
    }
}

#[tokio::test]
async fn route_timeout_zero_exempts_against_pipeline_default() {
    let table = RouteTable::new()
        .route_with_policy("/exempt", RoutePolicy::new().with_timeout_ms(0))
        .route_with_policy("/bounded", RoutePolicy::new().with_timeout_ms(1));
    let mut pipeline = Pipeline::new()
        .with_route_table(table)
        .with_timeout_ms(1);
    let ctx = context();
    let headers = BTreeMap::new();
    let call = OperationCall { operation: String::from("op"), payload: Vec::new(), metadata: BTreeMap::new() };
    let exempt = pipeline
        .invoke(PipelineRequest::new(&ctx, &call, &SleepyInvoker, &headers, "GET", "/exempt"))
        .await
        .expect("zero timeout exempts the route");
    assert_eq!(exempt.status, 200);
    let bounded = pipeline
        .invoke(PipelineRequest::new(&ctx, &call, &SleepyInvoker, &headers, "GET", "/bounded"))
        .await
        .expect_err("one millisecond budget must time out");
    assert!(bounded.code().contains("TIMEOUT"), "timeout code: {}", bounded.code());
}
