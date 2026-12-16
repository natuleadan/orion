#![cfg(all(feature = "resilience", feature = "rest"))]
#![allow(missing_docs, reason = "integration test")]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, DomainError, OperationCall, OperationInvoker,
    OperationOutput,
};
use orion_facade::{AppBuilder, BindAddress, KubeProbeState, StartMode};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

#[derive(Debug)]
struct RecordingInvoker {
    hits: Arc<AtomicUsize>,
}

impl OperationInvoker for RecordingInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        self.hits.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            Ok(OperationOutput {
                status: 200,
                payload: b"invoker".to_vec(),
                metadata: BTreeMap::from([(
                    String::from("content-type"),
                    String::from("text/plain"),
                )]),
            })
        })
    }
}

fn free_addr() -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind probe listener");
    listener.local_addr().expect("probe listener address")
}

async fn get_once(addr: SocketAddr, path: &str) -> Option<(u16, String)> {
    let mut stream = TcpStream::connect(addr).await.ok()?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.ok()?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.ok()?;
    let text = String::from_utf8_lossy(&buf).into_owned();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    Some((status, text))
}

async fn wait_ready(addr: SocketAddr, path: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if matches!(get_once(addr, path).await, Some((200, _))) {
            return;
        }
        assert!(tokio::time::Instant::now() < deadline, "server at {addr} never answered {path}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn configured_probes_bypass_the_invoker_only_for_probes() {
    let hits = Arc::new(AtomicUsize::new(0));
    let cancel = CancellationToken::new();
    let addr = free_addr();
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Tcp(addr))
        .with_invoker(Arc::new(RecordingInvoker { hits: Arc::clone(&hits) }))
        .with_cancellation(cancel.clone())
        .with_kube_probes(Arc::new(KubeProbeState::new()))
        .build()
        .expect("build app");
    let task = tokio::spawn(async move { app.run().await });

    wait_ready(addr, "/other").await;
    let before = hits.load(Ordering::SeqCst);
    let (status, body) = get_once(addr, "/livez").await.expect("livez response");
    assert_eq!(status, 200, "livez status");
    assert!(body.contains("alive"), "livez answered by probe state: {body}");
    assert_eq!(
        hits.load(Ordering::SeqCst),
        before,
        "configured GET probes must not reach the invoker"
    );

    let (status, body) = get_once(addr, "/other").await.expect("other response");
    assert_eq!(status, 200, "other status");
    assert!(body.contains("invoker"), "non-probe routes keep the full path: {body}");

    cancel.cancel();
    let _ = task.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_configured_probes_the_invoker_keeps_receiving_livez() {
    let hits = Arc::new(AtomicUsize::new(0));
    let cancel = CancellationToken::new();
    let addr = free_addr();
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Tcp(addr))
        .with_invoker(Arc::new(RecordingInvoker { hits: Arc::clone(&hits) }))
        .with_cancellation(cancel.clone())
        .build()
        .expect("build app");
    let task = tokio::spawn(async move { app.run().await });

    wait_ready(addr, "/livez").await;
    let (status, body) = get_once(addr, "/livez").await.expect("livez response");
    assert_eq!(status, 200, "livez status");
    assert!(body.contains("invoker"), "unconfigured probes keep the full path: {body}");
    assert!(hits.load(Ordering::SeqCst) >= 1, "invoker recorded the probe request");

    cancel.cancel();
    let _ = task.await;
}
