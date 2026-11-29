//! Real AuthN/AuthZ adapters exercised through the pipeline.

use std::collections::BTreeMap;

use orion_auth::{AuthRouter, CredentialSource, RoleHierarchy};
use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind, OperationCall,
    OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency, TenantScope, Uuid,
};
use orion_facade::{AuthHook, RouteGuard, Pipeline, PipelineRequest, RoleRouteGuard, RouterAuthHook};

#[derive(Debug)]
struct EchoInvoker;

impl OperationInvoker for EchoInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            Ok(OperationOutput {
                status: 200,
                payload: call.payload,
                metadata: BTreeMap::new(),
            })
        })
    }
}

fn router() -> AuthRouter {
    let mut auth = AuthRouter::new(vec![CredentialSource::ApiKey]);
    auth.add_api_key("sk-valid", "admin").expect("api key");
    auth
}

fn roles() -> RoleHierarchy {
    let mut hierarchy = RoleHierarchy::new();
    hierarchy.grant("admin", "orders.create");
    hierarchy
}

fn run<F>(f: F)
where
    F: std::future::Future<Output = ()>,
{
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(f);
}

#[test]
fn router_hook_resolves_valid_api_key() {
    let hook = RouterAuthHook::new(router());
    let headers = BTreeMap::from([(String::from("x-api-key"), String::from("sk-valid"))]);
    assert_eq!(hook.authenticate(&headers).expect("authenticated").as_deref(), Some("admin"));
}

#[test]
fn router_hook_rejects_invalid_api_key() {
    let hook = RouterAuthHook::new(router());
    let headers = BTreeMap::from([(String::from("x-api-key"), String::from("sk-wrong"))]);
    let err = hook.authenticate(&headers).expect_err("rejected");
    assert_eq!(err.kind(), ErrorKind::Unauthorized);
}

#[test]
fn router_hook_treats_absent_credentials_as_public() {
    let hook = RouterAuthHook::new(router());
    assert_eq!(hook.authenticate(&BTreeMap::new()).expect("public"), None);
}

#[test]
fn role_hook_enforces_grants() {
    let guard = RoleRouteGuard::new(roles());
    assert!(guard.authorize(Some("admin"), "orders.create").is_ok());
    let err = guard.authorize(Some("viewer"), "orders.create").expect_err("denied");
    assert_eq!(err.kind(), ErrorKind::Forbidden);
    let err = guard.authorize(None, "orders.create").expect_err("unauthenticated");
    assert_eq!(err.kind(), ErrorKind::Unauthorized);
}

#[test]
fn real_hooks_drive_the_pipeline() {
    run(async {
        let ctx = CallContext::new(
            TenantScope::Global,
            CorrelationId::new(Uuid::from_bytes([3; 16])),
            CancellationToken::new(),
            ReadConsistency::Primary,
            ProjectionRole::Authenticated,
        );
        let call = OperationCall {
            operation: String::from("orders.create"),
            payload: b"ok".to_vec(),
            metadata: BTreeMap::new(),
        };
        let invoker = EchoInvoker;
        let headers = BTreeMap::from([(String::from("x-api-key"), String::from("sk-valid"))]);
        let mut pipeline = Pipeline::new()
            .with_auth(Box::new(RouterAuthHook::new(router())))
            .with_guard(Box::new(RoleRouteGuard::new(roles())));
        let request = PipelineRequest::new(&ctx, &call, &invoker, &headers, "POST", "/orders");
        let output = pipeline.invoke(request).await.expect("authorized");
        assert_eq!(output.payload, b"ok");

        let empty = BTreeMap::new();
        let denied = PipelineRequest::new(&ctx, &call, &invoker, &empty, "POST", "/orders");
        let err = pipeline.invoke(denied).await.expect_err("no credentials");
        assert_eq!(err.kind(), ErrorKind::Unauthorized);
    });
}
