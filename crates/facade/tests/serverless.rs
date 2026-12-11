//! Socket-free serverless adapter over the pipeline dispatch.

use std::collections::BTreeMap;
use std::sync::Arc;

use orion_contracts::{
    BoxFuture, CallContext, DomainError, OperationCall, OperationInvoker, OperationOutput,
};
use orion_facade::ProtocolMux;
use orion_facade::pipeline::Pipeline;
use orion_facade::serverless::{ServerlessApp, ServerlessRequest};

#[derive(Debug)]
struct Echo;

impl OperationInvoker for Echo {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            Ok(OperationOutput { status: 200, payload: call.payload, metadata: BTreeMap::new() })
        })
    }
}

#[test]
fn modelled_request_dispatches_without_sockets() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let app = ServerlessApp::new(ProtocolMux::new(), Arc::new(Echo), Arc::new(Pipeline::new));
        let response = app
            .handle(ServerlessRequest {
                method: String::from("post"),
                path: String::from("/hello"),
                headers: BTreeMap::from([(String::from("X-Request-Id"), String::from("req-1"))]),
                body: b"ping".to_vec(),
            })
            .await;
        assert_eq!(response.status, 200, "modelled dispatch status");
        assert_eq!(response.body, b"ping", "echo payload round-trips without sockets");
    });
}

#[derive(Debug)]
struct TracedFailure;

impl OperationInvoker for TracedFailure {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            Err(
                DomainError::new(orion_contracts::ErrorKind::Internal, "TRACED_FAILURE", "boom")
                    .with_backtrace(),
            )
        })
    }
}

#[derive(Debug)]
struct PlainFailure;

impl OperationInvoker for PlainFailure {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            Err(DomainError::new(
                orion_contracts::ErrorKind::Internal,
                "PLAIN_FAILURE",
                "boom",
            ))
        })
    }
}

#[test]
fn attached_backtrace_serializes_in_debug_without_raw_newlines() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let traced = ServerlessApp::new(
            ProtocolMux::new(),
            Arc::new(TracedFailure),
            Arc::new(Pipeline::new),
        );
        let response = traced
            .handle(ServerlessRequest::new("POST", "/traced"))
            .await;
        let body = String::from_utf8_lossy(&response.body);
        assert!(body.contains("\"backtrace\""), "debug body carries the trace: {body}");
        assert!(!response.body.contains(&b'\n'), "trace newlines stay escaped in json");

        let plain = ServerlessApp::new(
            ProtocolMux::new(),
            Arc::new(PlainFailure),
            Arc::new(Pipeline::new),
        );
        let response = plain.handle(ServerlessRequest::new("POST", "/plain")).await;
        let body = String::from_utf8_lossy(&response.body);
        assert!(!body.contains("backtrace"), "no trace without explicit capture: {body}");
    });
}
