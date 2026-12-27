//! `Basic` credentials authenticate end to end through the operation pipeline.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use orion_auth::{AuthRouter, CredentialSource};
use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, OperationCall,
    OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency, TenantScope, Uuid,
};
use orion_server::{Pipeline, PipelineRequest, RoutePolicy, RouteTable, RouterAuthHook};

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
        self.seen.lock().expect("seen").push(ctx.authenticated_subject().map(str::to_owned));
        Box::pin(async move {
            Ok(OperationOutput { status: 200, payload: call.payload, metadata: BTreeMap::new() })
        })
    }
}

fn pipeline(modes: &[&str]) -> Pipeline {
    let router = AuthRouter::new(vec![CredentialSource::Basic]).with_basic_user("user", "pass");
    let table = RouteTable::new()
        .group("secure", RoutePolicy::new().with_auth_modes(modes))
        .route("/reports", "secure");
    Pipeline::new().with_auth(Box::new(RouterAuthHook::new(router))).with_route_table(table)
}

async fn invoke(
    pipeline: &mut Pipeline,
    authorization: Option<&str>,
    seen: &Arc<Mutex<Vec<Option<String>>>>,
) -> Result<OperationOutput, DomainError> {
    let ctx = CallContext::new(
        TenantScope::Global,
        CorrelationId::new(Uuid::from_bytes([4; 16])),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Authenticated,
    );
    let call = OperationCall {
        operation: String::from("reports.list"),
        payload: Vec::new(),
        metadata: BTreeMap::new(),
    };
    let invoker = RecordingInvoker { seen: Arc::clone(seen) };
    let headers: BTreeMap<String, String> = authorization
        .map(|value| (String::from("authorization"), String::from(value)))
        .into_iter()
        .collect();
    pipeline.invoke(PipelineRequest::new(&ctx, &call, &invoker, &headers, "GET", "/reports")).await
}

#[tokio::test]
async fn basic_credentials_authenticate_and_reach_the_handler() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let mut pipeline = pipeline(&["basic"]);
    let output = invoke(&mut pipeline, Some("Basic dXNlcjpwYXNz"), &seen).await.expect("valid basic");
    assert_eq!(output.status, 200);
    assert_eq!(*seen.lock().expect("seen"), vec![Some(String::from("user"))]);
}

#[tokio::test]
async fn wrong_or_missing_basic_credentials_never_reach_the_handler() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let mut pipeline = pipeline(&["basic"]);
    assert!(invoke(&mut pipeline, Some("Basic dXNlcjp3cm9uZw=="), &seen).await.is_err(), "wrong password");
    assert!(invoke(&mut pipeline, Some("Basic !!!"), &seen).await.is_err(), "malformed header");
    assert!(invoke(&mut pipeline, None, &seen).await.is_err(), "missing credentials");
    let mut bearer_only = self::pipeline(&["bearer"]);
    assert!(
        invoke(&mut bearer_only, Some("Basic dXNlcjpwYXNz"), &seen).await.is_err(),
        "a basic header does not satisfy a bearer-only route"
    );
    assert!(seen.lock().expect("seen").is_empty(), "handler never ran");
}
