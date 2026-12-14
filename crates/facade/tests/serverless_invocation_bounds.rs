//! Bounded invocation limits and header validation for the serverless polling loop.

#![cfg(feature = "serverless")]
#![allow(missing_docs, reason = "integration test")]

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use orion_contracts::{
    BoxFuture, CallContext, DomainError, OperationCall, OperationInvoker, OperationOutput,
};
use orion_facade::pipeline::Pipeline;
use orion_facade::ProtocolMux;
use orion_facade::serverless::ServerlessApp;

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

fn run_blocking<F>(f: F)
where
    F: std::future::Future<Output = ()>,
{
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("current-thread runtime")
        .block_on(f);
}

#[test]
fn serverless_runtime_loop_zero_max_invocations_exits_without_io() {
    let app = ServerlessApp::new(
        ProtocolMux::new(),
        Arc::new(EchoInvoker),
        Arc::new(Pipeline::new),
    );
    run_blocking(async move {
        app.run_runtime_loop("127.0.0.1:9", 0)
            .await
            .expect("zero max_invocations must return Ok without connecting");
    });
}

#[test]
fn serverless_runtime_loop_aborts_when_request_id_header_is_missing() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    let endpoint = listener.local_addr().expect("addr").to_string();
    let seen = Arc::new(AtomicUsize::new(0));
    let seen_srv = Arc::clone(&seen);

    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let mut buf = [0_u8; 1024];
        let _ = stream.read(&mut buf);
        seen_srv.fetch_add(1, Ordering::Relaxed);
        let body = b"{}";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(resp.as_bytes()).expect("write head");
        stream.write_all(body).expect("write body");
    });

    let app = ServerlessApp::new(
        ProtocolMux::new(),
        Arc::new(EchoInvoker),
        Arc::new(Pipeline::new),
    );
    run_blocking(async move {
        let err = app
            .run_runtime_loop(&endpoint, 1)
            .await
            .expect_err("missing request id header must abort");
        assert_eq!(err.code(), "SERVERLESS_RUNTIME_UNAVAILABLE");
    });

    handle.join().expect("server thread");
    assert_eq!(seen.load(Ordering::Relaxed), 1);
}
