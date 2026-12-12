//! Regression tests for lifecycle hook isolation, panic unwind safety,
//! RAII idempotency lease release, and status/header-preserving replays.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind,
    OperationCall, OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency, TenantScope,
    Uuid,
};
use orion_facade::interceptor::{InvocationInterceptor, ErrorRecoverer, InterceptDecision};
use orion_facade::{AppBuilder, Pipeline, PipelineRequest, StartMode, UniformQuota};
use orion_resilience::IdempotencyGuard;
use orion_runtime::{HookRegistry, LifecycleHook};

fn run<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(future)
}

fn test_context() -> CallContext {
    CallContext::new(
        TenantScope::Global,
        CorrelationId::new(Uuid::from_bytes([1; 16])),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Public,
    )
}

struct PanicThenCreateInvoker {
    attempts: AtomicUsize,
}

impl OperationInvoker for PanicThenCreateInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        let attempt = self.attempts.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            assert!(attempt != 0, "simulated handler panic");
            Ok(OperationOutput {
                status: 201,
                payload: br#"{"created":true}"#.to_vec(),
                metadata: BTreeMap::from([
                    (String::from("location"), String::from("/orders/77")),
                    (String::from("etag"), String::from("\"etag-77\"")),
                ]),
            })
        })
    }
}

struct PendingWaitInvoker {
    started: Arc<AtomicBool>,
}

impl OperationInvoker for PendingWaitInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        self.started.store(true, Ordering::SeqCst);
        Box::pin(std::future::pending())
    }
}

struct PanicAfterInterceptor;

impl InvocationInterceptor for PanicAfterInterceptor {
    fn before<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: &'a OperationCall,
        _headers: &'a BTreeMap<String, String>,
    ) -> BoxFuture<'a, Result<InterceptDecision, DomainError>> {
        Box::pin(async { Ok(InterceptDecision::Continue) })
    }

    fn after<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: &'a OperationCall,
        _headers: &'a BTreeMap<String, String>,
        _outcome: &'a mut Result<OperationOutput, DomainError>,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async { panic!("simulated after interceptor panic") })
    }
}

struct PanicFilter;

impl ErrorRecoverer for PanicFilter {
    fn filter<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _error: &'a DomainError,
    ) -> BoxFuture<'a, Option<OperationOutput>> {
        Box::pin(async { panic!("simulated filter panic") })
    }
}

struct OkInvoker;

impl OperationInvoker for OkInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async {
            Ok(OperationOutput {
                status: 200,
                payload: b"ok".to_vec(),
                metadata: BTreeMap::new(),
            })
        })
    }
}

struct FailingInvoker;

impl OperationInvoker for FailingInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async {
            Err(DomainError::new(
                ErrorKind::InvalidInput,
                "BAD_PAYLOAD",
                "bad",
            ))
        })
    }
}

#[test]
fn startup_hook_panic_does_not_abort_app_run() {
    run(async {
        let surviving = Arc::new(AtomicBool::new(false));
        let surviving_flag = Arc::clone(&surviving);
        let mut hooks = HookRegistry::new();
        hooks.subscribe("panicking", LifecycleHook::OnModuleInit, |_| {
            panic!("boom in startup hook");
        });
        hooks.subscribe("survivor", LifecycleHook::OnApplicationBootstrap, move |_| {
            surviving_flag.store(true, Ordering::SeqCst);
        });
        let token = CancellationToken::new();
        let canceller = token.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            canceller.cancel();
        });
        let app = AppBuilder::new()
            .with_mode(StartMode::WorkOnly)
            .with_invoker(Arc::new(OkInvoker))
            .with_hooks(Arc::new(hooks))
            .with_cancellation(token)
            .build()
            .expect("build app");
        app.run().await.expect("isolated startup hooks must survive panic");
        assert!(surviving.load(Ordering::SeqCst));
    });
}

#[test]
fn panic_in_handler_releases_lease_and_quota_and_replay_preserves_201_headers() {
    run(async {
        let mut pipeline = Pipeline::new()
            .with_idempotency(IdempotencyGuard::new(60_000))
            .with_uniform_quota(UniformQuota::new(4_096, 65_536, 4_096));
        let invoker = PanicThenCreateInvoker {
            attempts: AtomicUsize::new(0),
        };
        let ctx = test_context();
        let headers = BTreeMap::from([(String::from("idempotency-key"), String::from("idem-1"))]);
        let call = OperationCall {
            operation: String::from("orders.create"),
            payload: br#"{"sku":"a"}"#.to_vec(),
            metadata: BTreeMap::new(),
        };

        let first = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &invoker, &headers, "POST", "/orders"))
            .await;
        let err = first.expect_err("panicking handler returns 500 error");
        assert_eq!(err.kind().http_status(), 500);
        assert_eq!(err.code(), "PIPELINE_PANIC");
        assert_eq!(
            pipeline.uniform_quota().expect("quota").in_use(),
            0,
            "uniform ingress quota must release after panic"
        );

        let second = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &invoker, &headers, "POST", "/orders"))
            .await
            .expect("lease must have released after panic");
        assert_eq!(second.status, 201);
        assert_eq!(second.metadata.get("location").map(String::as_str), Some("/orders/77"));

        let third = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &invoker, &headers, "POST", "/orders"))
            .await
            .expect("idempotent replay must succeed");
        assert_eq!(invoker.attempts.load(Ordering::SeqCst), 2, "replay must not re-run handler");
        assert_eq!(third.status, 201);
        assert_eq!(third.metadata.get("location").map(String::as_str), Some("/orders/77"));
        assert_eq!(third.metadata.get("etag").map(String::as_str), Some("\"etag-77\""));
    });
}

#[test]
fn interceptor_after_and_exception_filter_panics_convert_to_500_without_unwinding() {
    run(async {
        let mut p_after = Pipeline::new().with_interceptor(Arc::new(PanicAfterInterceptor));
        let ctx = test_context();
        let headers = BTreeMap::new();
        let call = OperationCall {
            operation: String::from("orders.list"),
            payload: Vec::new(),
            metadata: BTreeMap::new(),
        };
        let err = p_after
            .invoke(PipelineRequest::new(&ctx, &call, &OkInvoker, &headers, "GET", "/orders"))
            .await
            .expect_err("after panic returns 500");
        assert_eq!(err.kind().http_status(), 500);
        assert_eq!(err.code(), "PIPELINE_PANIC");

        let mut p_filter = Pipeline::new().with_exception_filter(Arc::new(PanicFilter));
        let err = p_filter
            .invoke(PipelineRequest::new(&ctx, &call, &FailingInvoker, &headers, "GET", "/orders"))
            .await
            .expect_err("filter panic returns 500");
        assert_eq!(err.kind().http_status(), 500);
        assert_eq!(err.code(), "PIPELINE_PANIC");
    });
}

#[test]
fn cancelling_suspended_invocation_releases_idempotency_lease_via_drop() {
    run(async {
        let mut pipeline = Pipeline::new().with_idempotency(IdempotencyGuard::new(60_000));
        let ctx = test_context();
        let headers = BTreeMap::from([(String::from("idempotency-key"), String::from("idem-cancel"))]);
        let call = OperationCall {
            operation: String::from("orders.create"),
            payload: br#"{"sku":"b"}"#.to_vec(),
            metadata: BTreeMap::new(),
        };
        let started = Arc::new(AtomicBool::new(false));
        let pending = PendingWaitInvoker {
            started: Arc::clone(&started),
        };
        tokio::select! {
            _ = pipeline.invoke(PipelineRequest::new(&ctx, &call, &pending, &headers, "POST", "/orders")) => {
                unreachable!("pending invoker never completes");
            }
            () = async {
                while !started.load(Ordering::SeqCst) {
                    tokio::task::yield_now().await;
                }
            } => {}
        }
        let ok = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &OkInvoker, &headers, "POST", "/orders"))
            .await
            .expect("lease dropped with cancelled future so retry must not get IdempotencyInFlight");
        assert_eq!(ok.status, 200);
    });
}
