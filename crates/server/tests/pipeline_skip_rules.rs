//! Typed skip rules: segment-boundary matching and Authn/CSRF decomposition.

#![cfg(all(feature = "resilience", feature = "rest"))]
#![allow(missing_docs, reason = "integration test")]

use std::collections::BTreeMap;
use std::future::Future;

use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind,
    OperationCall, OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency, TenantScope,
    Uuid,
};
use orion_server::{AuthHook, RouteGuard, Pipeline, PipelineRequest};

fn run<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(future)
}

struct EchoInvoker;

impl OperationInvoker for EchoInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async {
            Ok(OperationOutput {
                status: 200,
                payload: call.payload,
                metadata: BTreeMap::new(),
            })
        })
    }
}

#[derive(Debug)]
struct DenyAuth;

impl AuthHook for DenyAuth {
    fn authenticate(
        &self,
        _headers: &BTreeMap<String, String>,
    ) -> Result<Option<String>, DomainError> {
        Err(DomainError::new(ErrorKind::Unauthorized, "DENY_AUTH", "denied"))
    }
}

#[derive(Debug)]
struct DenyGuard;

impl RouteGuard for DenyGuard {
    fn authorize(&self, _subject: Option<&str>, _permission: &str) -> Result<(), DomainError> {
        Err(DomainError::new(ErrorKind::Forbidden, "GUARD_DENIED", "permission denied"))
    }
}

fn context() -> CallContext {
    CallContext::new(
        TenantScope::Global,
        CorrelationId::new(Uuid::from_bytes([7; 16])),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Authenticated,
    )
}

fn call(operation: &str, payload: &[u8]) -> OperationCall {
    OperationCall {
        operation: operation.to_owned(),
        payload: payload.to_vec(),
        metadata: BTreeMap::new(),
    }
}

#[test]
fn skip_path_does_not_match_sibling_prefix() {
    run(async {
        let invoker = EchoInvoker;
        let ctx = context();
        let call = call("health.get", b"ok");
        let hdrs = BTreeMap::new();
        let request = PipelineRequest::new(&ctx, &call, &invoker, &hdrs, "GET", "/publicity");
        let mut pipeline = Pipeline::new()
            .with_skip_path("/public")
            .with_auth(Box::new(DenyAuth))
            .with_guard(Box::new(DenyGuard));
        assert!(pipeline.invoke(request).await.is_err(), "/publicity must not inherit the /public bypass");
    });
}

#[test]
fn typed_skip_rule_authn_only_still_enforces_csrf() {
    run(async {
        let invoker = EchoInvoker;
        let ctx = context();
        let call = call("health.get", b"ok");
        let hdrs = BTreeMap::new();
        // GET under the rule: authn skipped, handler runs despite DenyAuth.
        let request = PipelineRequest::new(&ctx, &call, &invoker, &hdrs, "GET", "/public/health");
        let mut pipeline = Pipeline::new()
            .with_skip_rule(orion_runtime::SkipRule::new("/public", [orion_runtime::SkipStage::Authn]))
            .with_auth(Box::new(DenyAuth));
        let output = pipeline.invoke(request).await.expect("authn skipped");
        assert_eq!(output.payload, b"ok");

        // POST with ambient cookie credentials: CSRF still enforced.
        let mut cookie_hdrs = BTreeMap::new();
        cookie_hdrs.insert(String::from("cookie"), String::from("session=abc"));
        let request = PipelineRequest::new(&ctx, &call, &invoker, &cookie_hdrs, "POST", "/public/health");
        let mut pipeline = Pipeline::new()
            .with_skip_rule(orion_runtime::SkipRule::new("/public", [orion_runtime::SkipStage::Authn]))
            .with_auth(Box::new(DenyAuth));
        assert!(pipeline.invoke(request).await.is_err(), "CSRF must still deny a cookie POST without token");

        // Explicitly skipping Csrf too lets the same request through.
        let request = PipelineRequest::new(&ctx, &call, &invoker, &cookie_hdrs, "POST", "/public/health");
        let mut pipeline = Pipeline::new()
            .with_skip_rule(orion_runtime::SkipRule::new(
                "/public",
                [orion_runtime::SkipStage::Authn, orion_runtime::SkipStage::Csrf],
            ))
            .with_auth(Box::new(DenyAuth));
        let output = pipeline.invoke(request).await.expect("csrf explicitly skipped");
        assert_eq!(output.payload, b"ok");
    });
}
