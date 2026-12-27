//! UDS listener limits: body ceiling and request timeout parity.

#![cfg(all(feature = "resilience", feature = "uds", unix))]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, DomainError, OperationCall, OperationInvoker,
    OperationOutput,
};
use orion_mux::ProtocolMux;
use orion_runtime::{HookRegistry, LifecycleEvent};
use orion_server::pipeline::Pipeline;
use orion_server::route_policies::RoutePolicies;
use orion_server::uds_server;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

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

fn socket_path(tag: &str) -> PathBuf {
    let unique = format!("orion-{tag}-{}-{}.sock", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_nanos()));
    std::env::temp_dir().join(unique)
}

async fn send_uds(path: &PathBuf, request: &[u8]) -> String {
    let mut stream = tokio::net::UnixStream::connect(path).await.expect("connect uds");
    stream.write_all(request).await.expect("write request");
    let mut response = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut response)).await;
    String::from_utf8_lossy(&response).into_owned()
}

#[tokio::test]
async fn uds_rejects_over_limit_body_with_413() {
    let path = socket_path("limit");
    let ready = Arc::new(tokio::sync::Notify::new());
    let ready_flag = Arc::clone(&ready);
    let mut hooks = HookRegistry::new();
    hooks.subscribe("uds-ready", LifecycleEvent::ListenerReady, move |_| ready_flag.notify_one());
    let cancel = CancellationToken::new();
    let srv_cancel = cancel.clone();
    let srv_path = path.clone();
    let factory: Arc<dyn Fn() -> Pipeline + Send + Sync> = Arc::new(|| Pipeline::new().with_max_body_bytes(4));
    let server = tokio::spawn(Box::pin(async move {
        Box::pin(uds_server::serve_http_unix(
            srv_path,
            Arc::new(ProtocolMux::new()),
            Arc::new(Echo),
            factory,
            None,
            RoutePolicies::default(),
            srv_cancel,
            None,
            Some(Arc::new(hooks)),
        ))
        .await
    }));
    tokio::time::timeout(Duration::from_secs(2), ready.notified()).await.expect("uds listener ready");
    let response = send_uds(&path, b"POST /items HTTP/1.1\r\nHost: localhost\r\nContent-Length: 8\r\nConnection: close\r\n\r\n12345678").await;
    assert!(response.starts_with("HTTP/1.1 413"), "oversize UDS body rejected: {response}");
    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
    let _ = std::fs::remove_file(path);
}

#[tokio::test]
async fn uds_request_timeout_returns_gateway_timeout() {
    let path = socket_path("timeout");
    let ready = Arc::new(tokio::sync::Notify::new());
    let ready_flag = Arc::clone(&ready);
    let mut hooks = HookRegistry::new();
    hooks.subscribe("uds-ready", LifecycleEvent::ListenerReady, move |_| ready_flag.notify_one());
    let cancel = CancellationToken::new();
    let srv_cancel = cancel.clone();
    let srv_path = path.clone();
    let server = tokio::spawn(Box::pin(async move {
        Box::pin(uds_server::serve_http_unix(
            srv_path,
            Arc::new(ProtocolMux::new()),
            Arc::new(Pending),
            Arc::new(|| Pipeline::new().with_timeout_ms(20)),
            None,
            RoutePolicies::default(),
            srv_cancel,
            None,
            Some(Arc::new(hooks)),
        ))
        .await
    }));
    tokio::time::timeout(Duration::from_secs(2), ready.notified()).await.expect("uds listener ready");
    let response = send_uds(&path, b"GET /slow HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await;
    assert!(response.contains("HTTP/1.1 504"), "Slow UDS request timed out: {response}");
    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
    let _ = std::fs::remove_file(path);
}
