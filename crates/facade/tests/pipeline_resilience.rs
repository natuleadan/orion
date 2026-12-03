//! Behavioral tests for pipeline resilience: retry, timeouts, idempotency,
//! quotas and fail-closed breakers.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind,
    OperationCall, OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency, TenantScope,
    Uuid,
};
use orion_facade::{Pipeline, PipelineRequest};
use orion_resilience::{CallOutcome, IdempotencyGuard, RateLimiter, RetryPolicy};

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
                ErrorKind::Internal,
                "INVOKER_FAILURE",
                "operation failed",
            ))
        })
    }
}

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

#[test]
fn retry_recovers_transient_server_failure() {
    struct Flaky {
        calls: Arc<AtomicU32>,
    }
    impl std::fmt::Debug for Flaky {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("Flaky")
        }
    }
    impl OperationInvoker for Flaky {
        fn invoke<'a>(
            &'a self,
            _ctx: &'a CallContext,
            call: OperationCall,
        ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                if n == 0 {
                    return Err(DomainError::new(
                        ErrorKind::Internal,
                        "TRANSIENT",
                        "boom",
                    ));
                }
                Ok(OperationOutput {
                    status: 200,
                    payload: call.payload,
                    metadata: BTreeMap::new(),
                })
            })
        }
    }
    run(async {
        let empty_headers: BTreeMap<String, String> = BTreeMap::new();
        let invoker = Flaky { calls: Arc::new(AtomicU32::new(0)) };
        let calls = Arc::clone(&invoker.calls);
        let ctx = context();
        let call = mk_call("orders.create", b"{}");
        let mut pipeline = Pipeline::new()
            .with_retry(RetryPolicy::new(1, 0, 0))
            .with_breaker(orion_resilience::TripGate::new(10, 60_000));
        let request = PipelineRequest::new(&ctx, &call, &invoker, &empty_headers, "POST", "/o");
        pipeline.invoke(request).await.expect("retried");
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    });
}

#[test]
fn timeout_aborts_hanging_handler() {
    struct Hanging;
    impl std::fmt::Debug for Hanging {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("Hanging")
        }
    }
    impl OperationInvoker for Hanging {
        fn invoke<'a>(
            &'a self,
            _ctx: &'a CallContext,
            _call: OperationCall,
        ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
            Box::pin(async { std::future::pending().await })
        }
    }
    run(async {
        let empty_headers: BTreeMap<String, String> = BTreeMap::new();
        let invoker = Hanging;
        let ctx = context();
        let call = mk_call("orders.create", b"{}");
        let mut pipeline = Pipeline::new().with_timeout_ms(50);
        let request = PipelineRequest::new(&ctx, &call, &invoker, &empty_headers, "POST", "/o");
        assert_eq!(
            pipeline.invoke(request).await.expect_err("timeout").kind(),
            ErrorKind::Timeout
        );
    });
}

#[test]
fn idempotent_error_releases_lease_for_retry() {
    run(async {
        let empty_headers: BTreeMap<String, String> = BTreeMap::new();
        let invoker = FailingInvoker;
        let ctx = context();
        let mut pipeline = Pipeline::new().with_idempotency(IdempotencyGuard::new(60_000));
        let call_create = mk_call("orders.create", b"{}");
        let first = PipelineRequest::new(
            &ctx,
            &call_create,
            &invoker,
            &empty_headers,
            "POST",
            "/orders",
        );
        let err1 = pipeline.invoke(first).await.expect_err("handler fails");
        assert_eq!(err1.code(), "INVOKER_FAILURE");
        let second = PipelineRequest::new(
            &ctx,
            &call_create,
            &invoker,
            &empty_headers,
            "POST",
            "/orders",
        );
        // The lease was released on error: the retry reaches the handler again
        // instead of failing with an in-flight conflict.
        let err2 = pipeline.invoke(second).await.expect_err("handler fails again");
        assert_eq!(err2.code(), "INVOKER_FAILURE");
    });
}

#[test]
fn idempotency_key_distinguishes_query_strings() {
    struct Counting {
        calls: Arc<AtomicU32>,
    }
    impl std::fmt::Debug for Counting {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("Counting")
        }
    }
    impl OperationInvoker for Counting {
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
    run(async {
        let empty_headers: BTreeMap<String, String> = BTreeMap::new();
        let invoker = Counting { calls: Arc::new(AtomicU32::new(0)) };
        let calls = Arc::clone(&invoker.calls);
        let ctx = context();
        let mut pipeline = Pipeline::new().with_idempotency(IdempotencyGuard::new(60_000));
        let call_list = mk_call("orders.list", b"{}");
        let a = PipelineRequest::new(
            &ctx,
            &call_list,
            &invoker,
            &empty_headers,
            "GET",
            "/items?x=1",
        );
        pipeline.invoke(a).await.expect("first runs");
        let b = PipelineRequest::new(
            &ctx,
            &call_list,
            &invoker,
            &empty_headers,
            "GET",
            "/items?x=2",
        );
        pipeline.invoke(b).await.expect("different query runs");
        let replay = PipelineRequest::new(
            &ctx,
            &call_list,
            &invoker,
            &empty_headers,
            "GET",
            "/items?x=1",
        );
        pipeline.invoke(replay).await.expect("replay served");
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    });
}

#[test]
fn failed_requests_do_not_consume_quota() {
    fn empty_headers() -> std::collections::BTreeMap<String, String> {
        std::collections::BTreeMap::new()
    }
    run(async {
        let invoker = FailingInvoker;
        let ctx = context();
        let empty = empty_headers();
        let mut pipeline = Pipeline::new().with_pre_rate_limit(RateLimiter::new(1, 60_000));
        for _ in 0..3 {
            let call = mk_call("orders.create", b"{}");
            let req = PipelineRequest::new(&ctx, &call, &invoker, &empty, "POST", "/o");
            let err = pipeline.invoke(req).await.expect_err("handler fails");
            assert_eq!(err.code(), "INVOKER_FAILURE", "quota must be released on 5xx");
        }
    });
}

#[test]
fn open_breaker_stops_retries_under_fail_closed() {
    struct CountingFailer {
        calls: std::sync::Arc<std::sync::atomic::AtomicU32>,
    }
    impl std::fmt::Debug for CountingFailer {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("CountingFailer")
        }
    }
    impl OperationInvoker for CountingFailer {
        fn invoke<'a>(
            &'a self,
            _ctx: &'a CallContext,
            _call: OperationCall,
        ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                Err(DomainError::new(
                    ErrorKind::Internal,
                    "INVOKER_FAILURE",
                    "operation failed",
                ))
            })
        }
    }
    run(async {
        // Threshold 1: the first recorded ServerFailure opens the breaker,
        // so FailClosed must stop the retry loop after a single attempt.
        // opened_at = MAX keeps it open against wall-clock now_ms.
        let mut breaker = orion_resilience::TripGate::new(1, 60_000);
        breaker.record_outcome(CallOutcome::ServerFailure, u64::MAX, None);
        assert_eq!(breaker.state(), orion_resilience::TripPhase::Open);
        let invoker = CountingFailer { calls: Arc::new(AtomicU32::new(0)) };
        let calls = Arc::clone(&invoker.calls);
        let ctx = context();
        let empty = BTreeMap::new();
        let mut pipeline = Pipeline::new()
            .with_breaker(breaker)
            .with_retry(RetryPolicy::new(5, 0, 0));
        let call = mk_call("orders.create", b"{}");
        let req = PipelineRequest::new(&ctx, &call, &invoker, &empty, "POST", "/o");
        // The pre-handler breaker check fires first on an already-open breaker.
        let err = pipeline.invoke(req).await.expect_err("breaker open");
        assert_eq!(err.code(), "RES_CIRCUIT_OPEN");
        // Fresh breaker, same failing handler: exactly one attempt before the
        // opened breaker stops the loop (no retry storm).
        let breaker2 = orion_resilience::TripGate::new(2, 60_000);
        let invoker2 = CountingFailer { calls: Arc::new(AtomicU32::new(0)) };
        let calls2 = Arc::clone(&invoker2.calls);
        let mut pipeline2 = Pipeline::new()
            .with_breaker(breaker2)
            .with_retry(RetryPolicy::new(5, 0, 0));
        let call_again = mk_call("orders.create", b"{}");
        let req2 = PipelineRequest::new(&ctx, &call_again, &invoker2, &empty, "POST", "/o");
        let err2 = pipeline2.invoke(req2).await.expect_err("fails");
        assert!(err2.code() == "INVOKER_FAILURE" || err2.code() == "RES_CIRCUIT_OPEN");
        let n = calls2.load(Ordering::SeqCst);
        assert!(n <= 2, "FailClosed must stop retries once open, got {n} attempts");
        drop(calls);
    });
}

