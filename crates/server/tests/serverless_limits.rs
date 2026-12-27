//! Serverless adapter limits: body ceiling and request timeout parity.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use orion_contracts::{
    BoxFuture, CallContext, DomainError, OperationCall, OperationInvoker, OperationOutput,
};
use orion_mux::ProtocolMux;
use orion_server::pipeline::Pipeline;
use orion_server::serverless::{ServerlessApp, ServerlessRequest};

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

#[derive(Debug)]
struct Pending;

impl OperationInvoker for Pending {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(std::future::pending())
    }
}

#[test]
fn serverless_rejects_over_limit_body_with_413() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let app = ServerlessApp::new(
            ProtocolMux::new(),
            Arc::new(Echo),
            Arc::new(|| Pipeline::new().with_max_body_bytes(4)),
        );
        let response = app
            .handle(ServerlessRequest {
                method: String::from("POST"),
                path: String::from("/items"),
                headers: BTreeMap::new(),
                body: b"12345678".to_vec(),
            })
            .await;
        assert_eq!(response.status, 413, "body over pipeline cap is rejected");
    });
}

#[test]
fn serverless_timeout_returns_request_timeout_error() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let app = ServerlessApp::new(
            ProtocolMux::new(),
            Arc::new(Pending),
            Arc::new(Pipeline::new),
        );
        let error = app
            .handle_with_timeout(ServerlessRequest::new("GET", "/slow"), Some(Duration::from_millis(5)))
            .await
            .expect_err("pending invocation times out");
        assert_eq!(error.code(), "REQUEST_TIMEOUT", "timeout uses the stable serverless code");
    });
}
