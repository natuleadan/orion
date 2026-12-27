//! Explicit transport profile reaches the served pipeline.

#![cfg(all(feature = "resilience", feature = "serverless"))]

use std::collections::BTreeMap;
use std::sync::Arc;

use orion_contracts::{
    BoxFuture, CallContext, DomainError, OperationCall, OperationInvoker, OperationOutput,
};
use orion_server::serverless::ServerlessRequest;
use orion_server::{AppBuilder, StartMode, TransportFamily, TransportProfile};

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

#[tokio::test]
async fn explicit_profile_payload_ceiling_reaches_served_pipeline() {
    let profile = TransportProfile::for_family(TransportFamily::Rest).with_max_payload_bytes(4);
    let app = AppBuilder::default()
        .with_mode(StartMode::Embedded)
        .with_transport_profile(profile)
        .with_invoker(Arc::new(Echo))
        .build()
        .expect("build")
        .to_serverless()
        .expect("serverless");
    let mut request = ServerlessRequest::new("POST", "/echo");
    request.body = b"12345".to_vec();
    let response = app.handle(request).await;
    assert_eq!(response.status, 413, "explicit profile cap overrides family preset");
}
