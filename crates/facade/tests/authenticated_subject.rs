//! The authenticated subject reaches handlers and interceptors via the call context.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use orion_auth::{AuthRouter, CredentialSource, TokenClaims, TokenIssuer};
use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, OperationCall,
    OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency, TenantScope, Uuid,
};
use orion_facade::{
    Pipeline, PipelineRequest, RoutePolicy, RouteTable, RouterAuthHook, intercept_fn,
};

#[derive(Debug)]
struct RecordingInvoker {
    seen: Arc<Mutex<Vec<Option<String>>>>,
}

impl OperationInvoker for RecordingInvoker {
    fn invoke<'a>(
        &'a self,
        ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        self.seen
            .lock()
            .expect("seen lock")
            .push(ctx.authenticated_subject().map(str::to_owned));
        Box::pin(async move {
            Ok(OperationOutput { status: 200, payload: call.payload, metadata: BTreeMap::new() })
        })
    }
}

fn context() -> CallContext {
    CallContext::new(
        TenantScope::Global,
        CorrelationId::new(Uuid::from_bytes([6; 16])),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Authenticated,
    )
}

fn call() -> OperationCall {
    OperationCall {
        operation: String::from("orders.create"),
        payload: b"ok".to_vec(),
        metadata: BTreeMap::new(),
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[tokio::test]
async fn authenticated_subject_reaches_handler_and_interceptor() {
    let now = now_secs();
    let issuer = TokenIssuer::new("k1", b"super-secret-signing-key".to_vec());
    let jwt = issuer
        .issue(&TokenClaims {
            sub: String::from("user-42"),
            purpose: String::from("access"),
            iat: now,
            exp: now + 3_600,
            auth_time: now,
            ..Default::default()
        })
        .expect("access token");
    let router = AuthRouter::new(vec![CredentialSource::Bearer]).with_issuer(issuer);

    let handler_seen = Arc::new(Mutex::new(Vec::new()));
    let interceptor_seen = Arc::new(Mutex::new(Vec::new()));
    let interceptor_recorder = Arc::clone(&interceptor_seen);
    let mut pipeline = Pipeline::new()
        .with_auth(Box::new(RouterAuthHook::new(router)))
        .with_interceptor(intercept_fn(move |ctx, _call, _headers| {
            interceptor_recorder
                .lock()
                .expect("interceptor lock")
                .push(ctx.authenticated_subject().map(str::to_owned));
            Ok(orion_facade::InterceptDecision::Continue)
        }));
    let invoker = RecordingInvoker { seen: Arc::clone(&handler_seen) };
    let headers = BTreeMap::from([(String::from("authorization"), format!("Bearer {jwt}"))]);
    let ctx = context();
    let operation = call();
    let output = pipeline
        .invoke(PipelineRequest::new(&ctx, &operation, &invoker, &headers, "POST", "/orders"))
        .await
        .expect("authenticated invoke");
    assert_eq!(output.status, 200);
    assert_eq!(
        *handler_seen.lock().expect("seen lock"),
        vec![Some(String::from("user-42"))],
        "handler reads the authenticated subject from its context"
    );
    assert_eq!(
        *interceptor_seen.lock().expect("interceptor lock"),
        vec![Some(String::from("user-42"))],
        "interceptors read the same authenticated subject"
    );
}

#[tokio::test]
async fn anonymous_invocation_carries_no_subject() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let mut pipeline = Pipeline::new();
    let invoker = RecordingInvoker { seen: Arc::clone(&seen) };
    let ctx = context();
    let operation = call();
    let output = pipeline
        .invoke(PipelineRequest::new(
            &ctx,
            &operation,
            &invoker,
            &BTreeMap::new(),
            "POST",
            "/orders",
        ))
        .await
        .expect("anonymous invoke");
    assert_eq!(output.status, 200);
    assert_eq!(
        *seen.lock().expect("seen lock"),
        vec![None],
        "without authentication the subject stays absent"
    );
}

#[tokio::test]
async fn rejected_authentication_never_reaches_the_handler() {
    let issuer = TokenIssuer::new("k1", b"super-secret-signing-key".to_vec());
    let router = AuthRouter::new(vec![CredentialSource::Bearer]).with_issuer(issuer);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let table = RouteTable::new()
        .group("secure", RoutePolicy::new().with_auth_modes(&["bearer"]))
        .route("/orders", "secure");
    let mut pipeline = Pipeline::new()
        .with_auth(Box::new(RouterAuthHook::new(router)))
        .with_route_table(table);
    let invoker = RecordingInvoker { seen: Arc::clone(&seen) };
    let ctx = context();
    let operation = call();
    let rejected = pipeline
        .invoke(PipelineRequest::new(
            &ctx,
            &operation,
            &invoker,
            &BTreeMap::new(),
            "POST",
            "/orders",
        ))
        .await;
    assert!(rejected.is_err(), "missing credentials are rejected");
    assert!(seen.lock().expect("seen lock").is_empty(), "handler never ran");
}
