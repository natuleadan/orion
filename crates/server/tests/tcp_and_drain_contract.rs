//! Real socket connection cap and deadline-bounded in-flight drain.

#![cfg(feature = "resilience")]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, DomainError, OperationCall,
    OperationInvoker, OperationOutput,
};
use orion_runtime::{HookRegistry, LifecycleEvent};
use orion_server::{
    AppBuilder, BindAddress, ConnectionAdmission, Pipeline, ServerTimeouts, StartMode,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::sync::Notify;

struct DropFlag(Arc<AtomicBool>);

impl Drop for DropFlag {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[derive(Debug)]
struct BlockingInvoker {
    calls: Arc<AtomicUsize>,
    entered: Arc<Notify>,
    release: Arc<Notify>,
    aborted: Option<Arc<AtomicBool>>,
}

impl OperationInvoker for BlockingInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        let first = self.calls.fetch_add(1, Ordering::SeqCst) == 0;
        let entered = Arc::clone(&self.entered);
        let release = Arc::clone(&self.release);
        let guard = self.aborted.as_ref().map(|flag| DropFlag(Arc::clone(flag)));
        Box::pin(async move {
            let _guard = guard;
            if first {
                entered.notify_one();
                release.notified().await;
            }
            Ok(OperationOutput { status: 200, payload: b"done".to_vec(), metadata: BTreeMap::default() })
        })
    }
}

fn ephemeral_addr() -> SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0").expect("bind").local_addr().expect("addr")
}

fn ready_hooks() -> (Arc<HookRegistry>, Arc<AtomicBool>) {
    let flag = Arc::new(AtomicBool::new(false));
    let sink = Arc::clone(&flag);
    let mut reg = HookRegistry::new();
    reg.subscribe("ready", LifecycleEvent::ListenerReady, move |_| { sink.store(true, Ordering::Release); });
    (Arc::new(reg), flag)
}

async fn wait_ready(flag: &AtomicBool) {
    for _ in 0..200 {
        if flag.load(Ordering::Acquire) { return; }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("server did not emit ListenerReady");
}

async fn send_raw(addr: SocketAddr, path: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.expect("write");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read");
    String::from_utf8_lossy(&raw).into_owned()
}

#[tokio::test]
async fn served_tcp_connection_cap_rejects_503_and_releases_on_close() {
    let addr = ephemeral_addr();
    let calls = Arc::new(AtomicUsize::new(0));
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let admission = ConnectionAdmission::new(1, 10);
    let (hooks, ready) = ready_hooks();
    let cancel = CancellationToken::new();
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Tcp(addr))
        .with_invoker(Arc::new(BlockingInvoker { calls: Arc::clone(&calls), entered: Arc::clone(&entered), release: Arc::clone(&release), aborted: None }))
        .with_admission(admission.clone())
        .with_hooks(hooks)
        .with_cancellation(cancel.clone())
        .build()
        .expect("build");
    let server = tokio::spawn(async move { app.run().await });
    wait_ready(&ready).await;

    let first = tokio::spawn(async move { send_raw(addr, "/hold").await });
    tokio::time::timeout(Duration::from_secs(2), entered.notified()).await.expect("first handler entered");
    let second = send_raw(addr, "/hold").await;
    assert!(second.starts_with("HTTP/1.1 503"), "socket cap rejects with 503: {second}");
    assert_eq!(calls.load(Ordering::SeqCst), 1, "second connection never reached handler");
    release.notify_one();
    let first_response = first.await.expect("first join");
    assert!(first_response.starts_with("HTTP/1.1 200"), "first connection served: {first_response}");
    for _ in 0..2_000 {
        if admission.active_connections() == 0 { break; }
        tokio::task::yield_now().await;
    }
    assert_eq!(admission.active_connections(), 0, "guard released when connection closed");
    let third = send_raw(addr, "/hold").await;
    assert!(third.starts_with("HTTP/1.1 200"), "slot reusable after close: {third}");

    cancel.cancel();
    let _ = server.await;
}

#[tokio::test]
async fn https_style_drain_waits_for_inflight_and_aborts_at_deadline() {
    let addr = ephemeral_addr();
    let calls = Arc::new(AtomicUsize::new(0));
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let aborted = Arc::new(AtomicBool::new(false));
    let (hooks, ready) = ready_hooks();
    let cancel = CancellationToken::new();
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Tcp(addr))
        .with_invoker(Arc::new(BlockingInvoker {
            calls: Arc::clone(&calls),
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
            aborted: Some(Arc::clone(&aborted)),
        }))
        .with_timeouts(ServerTimeouts { shutdown_drain_ms: 80, ..ServerTimeouts::default() })
        .with_pipeline_factory(Arc::new(Pipeline::new))
        .with_hooks(hooks)
        .with_cancellation(cancel.clone())
        .build()
        .expect("build");
    let server = tokio::spawn(async move { app.run().await });
    wait_ready(&ready).await;

    let client = tokio::spawn(async move { send_raw(addr, "/block").await });
    tokio::time::timeout(Duration::from_secs(2), entered.notified()).await.expect("handler entered");
    let started = Instant::now();
    cancel.cancel();
    let joined = tokio::time::timeout(Duration::from_secs(2), server).await.expect("server finishes after deadline");
    assert!(joined.expect("join").is_ok());
    let response = tokio::time::timeout(Duration::from_secs(2), client).await.expect("client released").expect("client join");
    assert!(!response.starts_with("HTTP/1.1 200"), "aborted request never returned 200: {response}");
    assert!(aborted.load(Ordering::SeqCst), "blocked connection task aborted at deadline");
    assert!(started.elapsed() >= Duration::from_millis(40), "drain waited near the configured deadline");

    // Server exits cleanly when no task remains; a released task drains before deadline.
    let _ = calls.load(Ordering::SeqCst);
}

#[tokio::test]
async fn drain_waits_for_released_handler_before_deadline() {
    let addr = ephemeral_addr();
    let calls = Arc::new(AtomicUsize::new(0));
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let (hooks, ready) = ready_hooks();
    let cancel = CancellationToken::new();
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Tcp(addr))
        .with_invoker(Arc::new(BlockingInvoker {
            calls: Arc::clone(&calls),
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
            aborted: None,
        }))
        .with_timeouts(ServerTimeouts { shutdown_drain_ms: 500, ..ServerTimeouts::default() })
        .with_pipeline_factory(Arc::new(Pipeline::new))
        .with_hooks(hooks)
        .with_cancellation(cancel.clone())
        .build()
        .expect("build");
    let mut server = tokio::spawn(async move { app.run().await });
    wait_ready(&ready).await;

    let client = tokio::spawn(async move { send_raw(addr, "/release").await });
    tokio::time::timeout(Duration::from_secs(2), entered.notified()).await.expect("handler entered");
    cancel.cancel();
    assert!(
        tokio::time::timeout(Duration::from_millis(30), &mut server).await.is_err(),
        "server keeps draining while the handler is in flight"
    );
    release.notify_one();
    let joined = tokio::time::timeout(Duration::from_secs(2), &mut server).await.expect("server finishes after release");
    assert!(joined.expect("join").is_ok());
    let response = tokio::time::timeout(Duration::from_secs(2), client).await.expect("client completes").expect("join");
    assert!(response.starts_with("HTTP/1.1 200"), "released in-flight request completes during drain: {response}");
}
