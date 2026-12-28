//! Recovery of `before()` failures by an outer `after()` layer.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind,
    OperationCall, OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency, TenantScope,
    Uuid,
};
use orion_server::{CallLayer, Pipeline, PipelineRequest};

fn context() -> CallContext {
    CallContext::new(
        TenantScope::Global,
        CorrelationId::new(Uuid::from_bytes([31; 16])),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Authenticated,
    )
}

#[derive(Debug)]
struct FailBefore;

impl CallLayer for FailBefore {
    fn before<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _headers: &'a BTreeMap<String, String>,
    ) -> BoxFuture<'a, Result<Option<OperationOutput>, DomainError>> {
        Box::pin(async { Err(DomainError::new(ErrorKind::Unavailable, "BEFORE_FAILED", "denied")) })
    }
}

#[derive(Debug)]
struct CountingRecoverAfter(Arc<AtomicUsize>);

impl CallLayer for CountingRecoverAfter {
    fn after<'a>(
        &'a self,
        _ctx: &'a CallContext,
        outcome: &'a mut Result<OperationOutput, DomainError>,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.0.fetch_add(1, Ordering::Relaxed);
            if outcome.is_err() {
                *outcome = Ok(OperationOutput {
                    status: 200,
                    payload: b"recovered".to_vec(),
                    metadata: BTreeMap::new(),
                });
            }
        })
    }
}

#[derive(Debug)]
struct RecordingInvoker(Arc<AtomicUsize>);

impl OperationInvoker for RecordingInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(OperationOutput { status: 200, payload: b"handler".to_vec(), metadata: BTreeMap::new() })
        })
    }
}

#[tokio::test]
async fn before_failure_recovered_by_after_short_circuits_handler_and_after_runs_once() {
    let handler_runs = Arc::new(AtomicUsize::new(0));
    let after_runs = Arc::new(AtomicUsize::new(0));
    let mut pipeline = Pipeline::new()
        .with_call_layer(Arc::new(CountingRecoverAfter(Arc::clone(&after_runs))))
        .with_call_layer(Arc::new(FailBefore));
    let ctx = context();
    let call = OperationCall {
        operation: String::from("orders.get"),
        payload: Vec::new(),
        metadata: BTreeMap::new(),
    };
    let output = pipeline
        .invoke(PipelineRequest::new(
            &ctx,
            &call,
            &RecordingInvoker(Arc::clone(&handler_runs)),
            &BTreeMap::new(),
            "GET",
            "/orders",
        ))
        .await
        .expect("after recovers before failure");
    assert_eq!(output.payload, b"recovered");
    assert_eq!(after_runs.load(Ordering::Relaxed), 1, "after runs exactly once");
    assert_eq!(handler_runs.load(Ordering::Relaxed), 0, "handler never invoked");
}
