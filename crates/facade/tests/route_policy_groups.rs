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
