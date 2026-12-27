//! Inbound gzip decoding parity on the serverless adapter.

#![cfg(all(feature = "resilience", feature = "serverless"))]

use std::collections::BTreeMap;
use std::sync::Arc;

use orion_contracts::{
    BoxFuture, CallContext, DomainError, OperationCall, OperationInvoker, OperationOutput,
};
use orion_server::serverless::ServerlessRequest;
use orion_server::{AppBuilder, StartMode};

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

fn app() -> orion_server::serverless::ServerlessApp {
    AppBuilder::default()
        .with_mode(StartMode::Embedded)
        .with_default_max_body_bytes(32)
        .with_invoker(Arc::new(Echo))
        .build()
        .expect("build")
        .to_serverless()
        .expect("serverless")
}

#[tokio::test]
async fn serverless_gzip_is_decoded_with_cap_and_bomb_rejected() {
    let app = app();
    let mut request = ServerlessRequest::new("POST", "/echo");
    request.headers.insert(String::from("content-encoding"), String::from("gzip"));
    request.body = orion_codec::gzip_compress(b"hello");
    let response = app.handle(request).await;
    assert_eq!(response.status, 200, "decoded body: {:?}", response.body);
    assert_eq!(response.body, b"hello");

    let mut bomb = ServerlessRequest::new("POST", "/echo");
    bomb.headers.insert(String::from("content-encoding"), String::from("gzip"));
    bomb.body = orion_codec::gzip_compress(&vec![b'a'; 512]);
    let response = app.handle(bomb).await;
    assert_eq!(response.status, 413, "decompressed bomb rejected");

    let mut raw = ServerlessRequest::new("POST", "/echo");
    raw.body = vec![b'x'; 33];
    let response = app.handle(raw).await;
    assert_eq!(response.status, 413, "raw body cap enforced");
}
