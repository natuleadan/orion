//! Retry classes, idempotency, route bulkhead, and breaker observer contracts.

#![cfg(feature = "resilience")]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind,
    OperationCall, OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency,
    TenantScope, Uuid,
};
use orion_resilience::{any_failure_predicate, RetryPolicy, TransitionCounter, TripGate};
use orion_server::shared::SharedGuards;
use orion_runtime::{HookRegistry, LifecycleEvent};
use orion_server::{AppBuilder, BindAddress, Pipeline, PipelineRequest, RoutePolicy, RouteTable, StartMode};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::sync::Notify;

fn context() -> CallContext {
    CallContext::new(
        TenantScope::Global,
        CorrelationId::new(Uuid::from_bytes([9; 16])),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Public,
    )
}

enum Reply {
    Status(u16),
    Fail(ErrorKind, &'static str),
}

struct ScriptedInvoker {
    replies: Vec<Reply>,
    calls: Arc<AtomicUsize>,
}

impl OperationInvoker for ScriptedInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        let index = self.calls.fetch_add(1, Ordering::SeqCst);
        let reply = &self.replies[index.min(self.replies.len() - 1)];
        let result = match reply {
            Reply::Status(status) => Ok(OperationOutput {
                status: *status,
                payload: Vec::new(),
                metadata: BTreeMap::new(),
            }),
            Reply::Fail(kind, code) => Err(DomainError::new(*kind, code, "scripted failure")),
        };
        Box::pin(async move { result })
    }
}

struct PendingThenOk {
    calls: Arc<AtomicUsize>,
}

impl OperationInvoker for PendingThenOk {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        let first = self.calls.fetch_add(1, Ordering::SeqCst) == 0;
        if first {
            Box::pin(async {
                std::future::pending::<()>().await;
                unreachable!("pending future never resolves")
            })
        } else {
            Box::pin(async {
                Ok(OperationOutput { status: 200, payload: Vec::new(), metadata: BTreeMap::new() })
            })
        }
    }
}

fn call() -> OperationCall {
    OperationCall { operation: String::from("orders.read"), payload: Vec::new(), metadata: BTreeMap::new() }
}

#[tokio::test]
async fn default_retry_retries_ok_statuses_and_err_408_for_idempotent_methods() {
    let ctx = context();
    let empty = BTreeMap::new();
    for replies in [
        vec![Reply::Status(500), Reply::Status(200)],
        vec![Reply::Status(429), Reply::Status(200)],
        vec![Reply::Fail(ErrorKind::RequestTimeout, "PIPELINE_CLIENT_TIMEOUT"), Reply::Status(200)],
    ] {
        let calls = Arc::new(AtomicUsize::new(0));
        let invoker = ScriptedInvoker { replies, calls: Arc::clone(&calls) };
        let mut pipeline = Pipeline::new().with_retry(RetryPolicy::new(2, 0, 0));
        let output = pipeline
            .invoke(PipelineRequest::new(&ctx, &call(), &invoker, &empty, "GET", "/orders"))
            .await
            .expect("retry recovers");
        assert_eq!(output.status, 200);
        assert_eq!(calls.load(Ordering::SeqCst), 2, "one retry after retryable failure");
    }
}

#[tokio::test]
async fn default_retry_blocks_post_until_predicate_is_explicit() {
    let ctx = context();
    let empty = BTreeMap::new();
    let calls = Arc::new(AtomicUsize::new(0));
    let invoker = ScriptedInvoker {
        replies: vec![Reply::Fail(ErrorKind::Internal, "INVOKER_FAILURE")],
        calls: Arc::clone(&calls),
    };
    let mut pipeline = Pipeline::new().with_retry(RetryPolicy::new(2, 0, 0));
    let error = pipeline
        .invoke(PipelineRequest::new(&ctx, &call(), &invoker, &empty, "POST", "/orders"))
        .await
        .expect_err("post failure");
    assert_eq!(error.code(), "INVOKER_FAILURE");
    assert_eq!(calls.load(Ordering::SeqCst), 1, "POST is not retried by default");

    let calls = Arc::new(AtomicUsize::new(0));
    let invoker = ScriptedInvoker {
        replies: vec![Reply::Fail(ErrorKind::Internal, "INVOKER_FAILURE")],
        calls: Arc::clone(&calls),
    };
    let mut idempotent = Pipeline::new().with_retry(RetryPolicy::new(2, 0, 0));
    let _ = idempotent
        .invoke(PipelineRequest::new(&ctx, &call(), &invoker, &empty, "PUT", "/orders"))
        .await
        .expect_err("put failure");
    assert_eq!(calls.load(Ordering::SeqCst), 3, "PUT retries twice");

    let calls = Arc::new(AtomicUsize::new(0));
    let invoker = ScriptedInvoker {
        replies: vec![Reply::Fail(ErrorKind::Internal, "INVOKER_FAILURE")],
        calls: Arc::clone(&calls),
    };
    let mut explicit = Pipeline::new()
        .with_retry(RetryPolicy::new(2, 0, 0))
        .with_retry_predicate(any_failure_predicate());
    let _ = explicit
        .invoke(PipelineRequest::new(&ctx, &call(), &invoker, &empty, "POST", "/orders"))
        .await
        .expect_err("explicit predicate allows post retries");
    assert_eq!(calls.load(Ordering::SeqCst), 3, "explicit predicate accepts POST");
}

#[test]
fn route_bulkhead_zero_clamps_to_one_and_clones_share_state() {
    let policy = RoutePolicy::new().with_bulkhead_limit(0);
    let cloned = policy.clone();
    let first = cloned.bulkhead.as_ref().expect("bulkhead").try_acquire().expect("first permit");
    assert!(policy.bulkhead.as_ref().expect("shared").try_acquire().is_err(), "clones share the limit");
    drop(first);
    assert!(policy.bulkhead.as_ref().expect("shared").try_acquire().is_ok(), "permit released on drop");
}

#[test]
fn route_bulkhead_overflow_maps_to_typed_unavailable_error() {
    let policy = RoutePolicy::new().with_bulkhead_limit(1);
    let held = policy.bulkhead.as_ref().expect("bulkhead").try_acquire().expect("held permit");
    let table = RouteTable::new().group("guarded", policy).route("/guarded", "guarded");
    tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime").block_on(async {
        let ctx = context();
        let empty = BTreeMap::new();
        let invoker = ScriptedInvoker { replies: vec![Reply::Status(200)], calls: Arc::new(AtomicUsize::new(0)) };
        let mut pipeline = Pipeline::new().with_route_table(table);
        let error = pipeline
            .invoke(PipelineRequest::new(&ctx, &call(), &invoker, &empty, "GET", "/guarded"))
            .await
            .expect_err("route bulkhead overflow");
        assert_eq!(error.kind(), ErrorKind::Unavailable);
        assert_eq!(error.code(), "RES_BULKHEAD_FULL");
    });
    drop(held);
}

#[test]
fn route_bulkhead_releases_permit_after_route_timeout() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(async {
            let table = RouteTable::new()
                .group("slow", RoutePolicy::new().with_bulkhead_limit(1).with_timeout_ms(10))
                .route("/slow", "slow");
            let calls = Arc::new(AtomicUsize::new(0));
            let invoker = PendingThenOk { calls: Arc::clone(&calls) };
            let mut pipeline = Pipeline::new().with_route_table(table);
            let ctx = context();
            let empty = BTreeMap::new();
            let first = pipeline
                .invoke(PipelineRequest::new(&ctx, &call(), &invoker, &empty, "GET", "/slow"))
                .await;
            assert!(first.is_err(), "pending handler times out");
            let second = pipeline
                .invoke(PipelineRequest::new(&ctx, &call(), &invoker, &empty, "GET", "/slow"))
                .await
                .expect("permit was released after timeout");
            assert_eq!(second.status, 200);
            assert_eq!(calls.load(Ordering::SeqCst), 2);
        });
}

#[derive(Debug)]
struct BlockingInvoker {
    calls: Arc<AtomicUsize>,
    entered: Arc<Notify>,
    release: Arc<Notify>,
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
        Box::pin(async move {
            if first {
                entered.notify_one();
                release.notified().await;
            }
            Ok(OperationOutput { status: 200, payload: b"done".to_vec(), metadata: BTreeMap::new() })
        })
    }
}

#[derive(Debug)]
struct FailingInvoker;

impl OperationInvoker for FailingInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async { Err(DomainError::new(ErrorKind::Internal, "INVOKER_FAILURE", "failed")) })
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

async fn send(addr: SocketAddr, path: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream.write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").as_bytes()).await.expect("write");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read");
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text.lines().next().and_then(|l| l.split_whitespace().nth(1)).and_then(|c| c.parse().ok()).expect("status");
    let body = text.split_once("\r\n\r\n").map_or(String::new(), |(_, b)| b.to_string());
    (status, body)
}

#[tokio::test]
async fn served_route_bulkhead_returns_503_code_and_releases_permit() {
    let addr = ephemeral_addr();
    let calls = Arc::new(AtomicUsize::new(0));
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let invoker = Arc::new(BlockingInvoker { calls: Arc::clone(&calls), entered: Arc::clone(&entered), release: Arc::clone(&release) });
    let table = RouteTable::new()
        .group("guarded", RoutePolicy::new().with_bulkhead_limit(1))
        .route("/guarded", "guarded");
    let (hooks, ready) = ready_hooks();
    let cancel = CancellationToken::new();
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Tcp(addr))
        .with_invoker(invoker)
        .with_pipeline_factory(Arc::new(move || Pipeline::new().with_route_table(table.clone())))
        .with_hooks(hooks)
        .with_cancellation(cancel.clone())
        .build()
        .expect("build");
    let server = tokio::spawn(async move { app.run().await });
    wait_ready(&ready).await;

    let first = tokio::spawn(async move { send(addr, "/guarded").await });
    tokio::time::timeout(Duration::from_secs(2), entered.notified()).await.expect("handler entered");
    let (second_status, second_body) = send(addr, "/guarded").await;
    assert_eq!(second_status, 503, "route bulkhead overflow is 503: {second_body}");
    assert_eq!(calls.load(Ordering::SeqCst), 1, "second request never reached handler");
    release.notify_one();
    let (first_status, _) = first.await.expect("first join");
    assert_eq!(first_status, 200);
    let (third_status, _) = send(addr, "/guarded").await;
    assert_eq!(third_status, 200, "permit released after first handler completes");

    cancel.cancel();
    let _ = server.await;
}

#[tokio::test]
async fn app_builder_breaker_observer_observes_real_transitions() {
    let addr = ephemeral_addr();
    let observer = Arc::new(TransitionCounter::new());
    let (hooks, ready) = ready_hooks();
    let cancel = CancellationToken::new();
    let concrete: Arc<TransitionCounter> = Arc::clone(&observer);
    let observer_port: Arc<dyn orion_resilience::BreakerObserver> = concrete;
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Tcp(addr))
        .with_invoker(Arc::new(FailingInvoker))
        .with_shared_guards(SharedGuards::new().with_breaker(TripGate::new(1, 60_000)))
        .with_breaker_observer(observer_port)
        .with_hooks(hooks)
        .with_cancellation(cancel.clone())
        .build()
        .expect("build");
    let server = tokio::spawn(async move { app.run().await });
    wait_ready(&ready).await;

    let (status, _) = send(addr, "/fail").await;
    assert_eq!(status, 500);
    assert!(observer.transitions_total() >= 1, "observer saw the trip transition");
    assert_eq!(observer.state(), orion_resilience::TripPhase::Open);
    let (second, _) = send(addr, "/fail").await;
    assert_eq!(second, 503, "open breaker now fast-fails");

    cancel.cancel();
    let _ = server.await;
}
