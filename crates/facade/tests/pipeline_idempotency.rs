//! Pipeline idempotency: bounded-wait replay and participation gating.

#![allow(missing_docs, reason = "integration test")]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError,
    OperationCall, OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency,
    TenantScope, Uuid,
};
use orion_facade::shared::SharedGuards;
use orion_facade::{Pipeline, PipelineRequest};
use orion_resilience::IdempotencyGuard;

fn context() -> CallContext {
    CallContext::new(
        TenantScope::Global,
        CorrelationId::new(Uuid::from_bytes([7; 16])),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Authenticated,
    )
}

fn mk_call(operation: &str, payload: &[u8]) -> OperationCall {
    OperationCall {
        operation: operation.to_owned(),
        payload: payload.to_vec(),
        metadata: BTreeMap::new(),
    }
}

fn run<F>(f: F)
where
    F: std::future::Future<Output = ()>,
{
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("current-thread runtime")
        .block_on(f);
}


struct CountingEcho {
    calls: Arc<AtomicU32>,
}
impl std::fmt::Debug for CountingEcho {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CountingEcho")
    }
}
impl OperationInvoker for CountingEcho {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            Ok(OperationOutput {
                status: 200,
                payload: call.payload,
                metadata: BTreeMap::new(),
            })
        })
    }
}


#[derive(Debug)]
struct GateInvoker {
    calls: Arc<AtomicU32>,
    started: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
    completing: Arc<tokio::sync::Notify>,
    finish: Arc<tokio::sync::Notify>,
}

impl OperationInvoker for GateInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let started = Arc::clone(&self.started);
        let release = Arc::clone(&self.release);
        let completing = Arc::clone(&self.completing);
        let finish = Arc::clone(&self.finish);
        Box::pin(async move {
            started.notify_one();
            release.notified().await;
            completing.notify_one();
            finish.notified().await;
            Ok(OperationOutput {
                status: 201,
                payload: b"executed".to_vec(),
                metadata: BTreeMap::new(),
            })
        })
    }
}

#[test]
fn concurrent_same_key_waits_for_completion_and_replays() {
    let guards = SharedGuards::new().with_idempotency(IdempotencyGuard::new(60_000));
    let calls = Arc::new(AtomicU32::new(0));
    let started = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let completing = Arc::new(tokio::sync::Notify::new());
    let finish = Arc::new(tokio::sync::Notify::new());
    let gate = GateInvoker {
        calls: Arc::clone(&calls),
        started: Arc::clone(&started),
        release: Arc::clone(&release),
        completing: Arc::clone(&completing),
        finish: Arc::clone(&finish),
    };
    let second_ready = Arc::new(tokio::sync::Notify::new());
    let headers = BTreeMap::from([(String::from("idempotency-key"), String::from("race-9"))]);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("runtime");
    std::thread::scope(|scope| {
        let handle = runtime.handle();
        let guards_ref = &guards;
        let gate_ref = &gate;
        let headers_ref = &headers;
        let second_ref = &second_ready;
        let first = scope.spawn(move || {
            let ctx = context();
            let call = mk_call("orders.create", b"{}");
            let mut pipeline = Pipeline::new().with_shared_bundle(guards_ref);
            handle.block_on(async move {
                pipeline
                    .invoke(PipelineRequest::new(&ctx, &call, gate_ref, headers_ref, "POST", "/orders"))
                    .await
            })
        });
        handle.block_on(async { started.notified().await });
        // Hold the shared guard lock: the second serve parks on its first
        // claim acquisition (FIFO-queued before the first serve can
        // complete), so unlocking after the two-phase release guarantees
        // the second serve observes the lease in flight and waits.
        let mut shared_guard = guards.idempotency_guard().expect("shared guard");
        let held_guard = shared_guard.lock();
        let second = scope.spawn(move || {
            let ctx = context();
            let call = mk_call("orders.create", b"{}");
            let mut pipeline = Pipeline::new().with_shared_bundle(guards_ref);
            second_ref.notify_one();
            handle.block_on(async move {
                pipeline
                    .invoke(PipelineRequest::new(&ctx, &call, gate_ref, headers_ref, "POST", "/orders"))
                    .await
            })
        });
        // Two-phase release: the second serve is inside its invoke while the
        // first handler is still gated, so its claim must fail in-flight and
        // take the bounded wait (not the completed fast path).
        handle.block_on(async { second_ready.notified().await });
        release.notify_one();
        handle.block_on(async { completing.notified().await });
        drop(held_guard);
        finish.notify_one();
        let first_out = first.join().expect("first thread").expect("first completes");
        let second_out = second.join().expect("second thread").expect("second waits then replays");
        assert_eq!(first_out.payload, b"executed");
        assert_eq!(second_out.payload, b"executed", "second serve is the bounded-wait replay");
        assert_eq!(calls.load(Ordering::SeqCst), 1, "handler executed exactly once");
    });
}

#[test]
fn idempotency_participation_requires_unsafe_method_and_key() {
    run(async {
        let ctx = context();
        let counting = CountingEcho { calls: Arc::new(AtomicU32::new(0)) };
        let calls = Arc::clone(&counting.calls);
        let mut pipeline = Pipeline::new().with_idempotency(IdempotencyGuard::new(60_000));
        let keyed = BTreeMap::from([(String::from("idempotency-key"), String::from("k-1"))]);
        let empty: BTreeMap<String, String> = BTreeMap::new();
        for _ in 0..2 {
            let call = mk_call("orders.create", b"{}");
            pipeline
                .invoke(PipelineRequest::new(&ctx, &call, &counting, &keyed, "GET", "/orders"))
                .await
                .expect("get dispatched");
        }
        assert_eq!(calls.load(Ordering::SeqCst), 2, "GET never replays even with a key");
        for _ in 0..2 {
            let call = mk_call("orders.create", b"{}");
            pipeline
                .invoke(PipelineRequest::new(&ctx, &call, &counting, &empty, "POST", "/orders"))
                .await
                .expect("post dispatched");
        }
        assert_eq!(calls.load(Ordering::SeqCst), 4, "POST without a key never replays");
        let oversized = BTreeMap::from([(String::from("idempotency-key"), "x".repeat(257))]);
        let call = mk_call("orders.create", b"{}");
        let err = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &counting, &oversized, "POST", "/orders"))
            .await
            .expect_err("overlong key rejected");
        assert_eq!(err.code(), "IDEMPOTENCY_KEY_INVALID");
        assert_eq!(calls.load(Ordering::SeqCst), 4, "rejected before the handler");
    });
}

#[derive(Debug)]
struct TagLocalInterceptor;

impl orion_facade::InvocationInterceptor for TagLocalInterceptor {
    fn before<'a>(
        &'a self,
        ctx: &'a CallContext,
        _call: &'a OperationCall,
        _headers: &'a BTreeMap<String, String>,
    ) -> BoxFuture<'a, Result<orion_facade::InterceptDecision, DomainError>> {
        Box::pin(async move {
            Ok(orion_facade::InterceptDecision::ContinueWithContext(
                ctx.clone().with_local("tag", "blue"),
            ))
        })
    }
}

#[derive(Debug)]
struct LocalEcho;

impl OperationInvoker for LocalEcho {
    fn invoke<'a>(
        &'a self,
        ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        let tag = ctx.local("tag").unwrap_or("missing").to_string();
        Box::pin(async move {
            Ok(OperationOutput {
                status: 200,
                payload: tag.into_bytes(),
                metadata: BTreeMap::new(),
            })
        })
    }
}

#[test]
fn interceptor_locals_reach_the_handler() {
    run(async {
        let ctx = context();
        let invoker = LocalEcho;
        let mut pipeline = Pipeline::new().with_interceptor(Arc::new(TagLocalInterceptor));
        let call = mk_call("orders.create", b"{}");
        let out = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &invoker, &BTreeMap::new(), "POST", "/orders"))
            .await
            .expect("dispatched");
        assert_eq!(out.payload, b"blue", "interceptor-set local is visible to the handler");
        assert_eq!(ctx.local("tag"), None, "original context snapshot is untouched");
    });
}

#[derive(Debug)]
struct FailingInvoker;

impl OperationInvoker for FailingInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async {
            Err(DomainError::new(
                orion_contracts::ErrorKind::Internal,
                "BOOM",
                "handler failed",
            ))
        })
    }
}

#[test]
fn error_renderer_replaces_the_whole_error_outcome() {
    run(async {
        let ctx = context();
        let invoker = FailingInvoker;
        let mut pipeline = Pipeline::new().with_error_renderer(Arc::new(|_ctx, error| {
            (error.code() == "BOOM").then(|| OperationOutput {
                status: 418,
                payload: b"rendered".to_vec(),
                metadata: BTreeMap::new(),
            })
        }));
        let call = mk_call("orders.create", b"{}");
        let out = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &invoker, &BTreeMap::new(), "POST", "/orders"))
            .await
            .expect("renderer recovers the outcome");
        assert_eq!(out.status, 418);
        assert_eq!(out.payload, b"rendered");
    });
}

#[derive(Debug)]
struct RejectBadBody;

impl orion_facade::BodyChecker for RejectBadBody {
    fn validate_body(&self, _ctx: &CallContext, body: &[u8]) -> Result<(), DomainError> {
        if body.windows(3).any(|window| window == b"bad") {
            return Err(DomainError::new(
                orion_contracts::ErrorKind::InvalidInput,
                "BODY_REJECTED",
                "body contains a banned substring",
            ));
        }
        Ok(())
    }
}

#[test]
fn body_validator_gates_the_handler_and_honors_skip_local() {
    run(async {
        let ctx = context();
        let counting = CountingEcho { calls: Arc::new(AtomicU32::new(0)) };
        let calls = Arc::clone(&counting.calls);
        let mut pipeline = Pipeline::new().with_body_checker(Arc::new(RejectBadBody));

        let bad_call = mk_call("orders.create", b"{\"x\":\"bad\"}");
        let err = pipeline
            .invoke(PipelineRequest::new(&ctx, &bad_call, &counting, &BTreeMap::new(), "POST", "/orders"))
            .await
            .expect_err("validator rejects before the handler");
        assert_eq!(err.code(), "BODY_REJECTED");
        assert_eq!(calls.load(Ordering::SeqCst), 0, "handler never ran");

        let skip_ctx = ctx.clone().with_local("skip_body_validation", "1");
        let skipped = pipeline
            .invoke(PipelineRequest::new(&skip_ctx, &bad_call, &counting, &BTreeMap::new(), "POST", "/orders"))
            .await
            .expect("skip local bypasses the validator");
        assert_eq!(skipped.status, 200);
        assert_eq!(calls.load(Ordering::SeqCst), 1, "handler ran once after skip");

        let good_call = mk_call("orders.create", b"{\"x\":\"fine\"}");
        pipeline
            .invoke(PipelineRequest::new(&ctx, &good_call, &counting, &BTreeMap::new(), "POST", "/orders"))
            .await
            .expect("clean body passes");
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    });
}
