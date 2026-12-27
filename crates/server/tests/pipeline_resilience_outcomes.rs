//! Behavioral tests for pipeline resilience: retry, timeouts, idempotency,
//! quotas and fail-closed breakers.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind,
    OperationCall, OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency, TenantScope,
    Uuid, red_snapshot,
};
use orion_server::route_policies::{RoutePolicy, RouteTable};
use orion_server::shared::SharedGuards;
use orion_server::{ErrorRecoveryChain, Pipeline, PipelineRequest};
use orion_resilience::{
    BurstTokens, CallOutcome, FailurePolicy, IdempotencyGuard, RateLimiter, RetryPolicy, SlidingWindowLimiter,
    TokenBucketLimiter, TokensPerSecond,
};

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


// Continued resilience battery: per-route failure policy and RED outcome recording.
struct Echo;
impl std::fmt::Debug for Echo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Echo")
    }
}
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


struct NotFoundFail;
impl std::fmt::Debug for NotFoundFail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NotFoundFail")
    }
}
impl OperationInvoker for NotFoundFail {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            Err(DomainError::new(ErrorKind::NotFound, "NOT_FOUND", "gone"))
        })
    }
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

#[test]
fn route_failure_policy_overrides_pipeline_default() {
    struct CountingFailer {
        calls: Arc<AtomicU32>,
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
                Err(DomainError::new(ErrorKind::Internal, "INVOKER_FAILURE", "operation failed"))
            })
        }
    }
    run(async {
        // Breaker pre-opened at u64::MAX so wall-clock now_ms never reaches
        // the cooldown expiry during the test.
        let mut breaker = orion_resilience::TripGate::new(1, 60_000);
        breaker.record_outcome(CallOutcome::ServerFailure, u64::MAX, None);
        let bundle = SharedGuards::new().with_breaker(breaker);
        let table = RouteTable::new()
            .group("open", RoutePolicy::new().with_failure_policy(FailurePolicy::FailOpen))
            .route("/open", "open")
            .group("closed", RoutePolicy::new())
            .route("/closed", "closed");
        let invoker = CountingFailer { calls: Arc::new(AtomicU32::new(0)) };
        let calls = Arc::clone(&invoker.calls);
        let ctx = context();
        let empty = BTreeMap::new();

        // FailOpen route: handler runs despite the open breaker, with retries.
        let mut open_pipeline = Pipeline::new()
            .with_route_table(table.clone())
            .with_retry(RetryPolicy::new(2, 0, 0))
            .with_shared_bundle(&bundle);
        let open_call = mk_call("orders.create", b"{}");
        let open_req = PipelineRequest::new(&ctx, &open_call, &invoker, &empty, "GET", "/open");
        let open_err = open_pipeline.invoke(open_req).await.expect_err("handler fails");
        assert_eq!(open_err.code(), "INVOKER_FAILURE", "FailOpen route reaches the handler");
        assert_eq!(calls.load(Ordering::SeqCst), 3, "initial attempt plus 2 retries");

        // Route without its own policy inherits the pipeline FailClosed.
        let mut closed_pipeline = Pipeline::new().with_route_table(table).with_shared_bundle(&bundle);
        let closed_call = mk_call("orders.create", b"{}");
        let closed_req =
            PipelineRequest::new(&ctx, &closed_call, &invoker, &empty, "GET", "/closed");
        let closed_out = closed_pipeline.invoke(closed_req).await.expect("global breaker opens as a 503 output");
        assert_eq!(closed_out.status, 503, "FailClosed route maps the open global breaker to 503");
        assert!(closed_out.metadata.contains_key("Retry-After"), "open global breaker carries Retry-After: {:?}", closed_out.metadata);
        assert_eq!(calls.load(Ordering::SeqCst), 3, "FailClosed route never reaches handler");
    });
}

#[test]
fn pipeline_records_dispatched_outcomes_in_red_counters() {
    run(async {
        let empty = BTreeMap::new();
        let ctx = context();

        let before = red_snapshot();
        let mut pipeline = Pipeline::new().with_outcome_metrics();
        let call = mk_call("orders.create", b"{}");
        pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &Echo, &empty, "POST", "/o"))
            .await
            .expect("echo dispatched");
        let after = red_snapshot();
        assert!(
            after.requests > before.requests,
            "successful dispatch recorded in RED counters ({} -> {})",
            before.requests,
            after.requests
        );

        let failing = FailingInvoker;
        let mut failing_pipeline = Pipeline::new().with_outcome_metrics();
        let call2 = mk_call("orders.create", b"{}");
        failing_pipeline
            .invoke(PipelineRequest::new(&ctx, &call2, &failing, &empty, "POST", "/o"))
            .await
            .expect_err("handler fails");
        let after_err = red_snapshot();
        assert!(
            after_err.errors > after.errors,
            "server-error dispatch recorded in RED counters ({} -> {})",
            after.errors,
            after_err.errors
        );

        // 4xx outcomes increment requests and the client-error class,
        // never the server-error counter for that dispatch.
        let classes_before = orion_contracts::status_class_snapshot();
        let mut not_found_pipeline = Pipeline::new().with_outcome_metrics();
        let call3 = mk_call("orders.create", b"{}");
        not_found_pipeline
            .invoke(PipelineRequest::new(&ctx, &call3, &NotFoundFail, &empty, "POST", "/o"))
            .await
            .expect_err("not found");
        let classes_after = orion_contracts::status_class_snapshot();
        assert!(
            classes_after.client_error > classes_before.client_error,
            "4xx dispatch recorded in the client-error class ({} -> {})",
            classes_before.client_error,
            classes_after.client_error
        );

        // Idempotent replays are recorded too: two invokes, one handler run.
        let counting = CountingEcho { calls: Arc::new(AtomicU32::new(0)) };
        let counting_calls = Arc::clone(&counting.calls);
        let mut idem_pipeline =
            Pipeline::new().with_outcome_metrics().with_idempotency(IdempotencyGuard::new(60_000));
        let replay_before = red_snapshot().requests;
        let idem_headers = BTreeMap::from([(String::from("idempotency-key"), String::from("replay-1"))]);
        for _ in 0..2 {
            let call4 = mk_call("orders.create", b"{}");
            idem_pipeline
                .invoke(PipelineRequest::new(&ctx, &call4, &counting, &idem_headers, "POST", "/orders"))
                .await
                .expect("dispatched or replayed");
        }
        assert_eq!(counting_calls.load(Ordering::SeqCst), 1, "second serve is a replay");
        assert!(
            red_snapshot().requests >= replay_before + 2,
            "dispatch and its replay are both recorded"
        );
    });
}

#[test]
fn retry_storm_alone_never_opens_the_logical_breaker() {
    #[derive(Debug)]
    struct AlwaysFailing {
        calls: Arc<AtomicU32>,
    }
    impl OperationInvoker for AlwaysFailing {
        fn invoke<'a>(
            &'a self,
            _ctx: &'a CallContext,
            _call: OperationCall,
        ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                Err(DomainError::new(ErrorKind::Internal, "INVOKER_FAILURE", "operation failed"))
            })
        }
    }

    run(async {
        // Threshold 3 logical failures; each logical call burns
        // 1 initial attempt + 2 retries against the handler.
        let breaker = orion_resilience::TripGate::new(3, 60_000);
        let bundle = SharedGuards::new().with_breaker(breaker);
        let invoker = AlwaysFailing { calls: Arc::new(AtomicU32::new(0)) };
        let calls = Arc::clone(&invoker.calls);
        let ctx = context();
        let empty = BTreeMap::new();
        let mut pipeline = Pipeline::new()
            .with_retry(RetryPolicy::new(2, 0, 0))
            .with_shared_bundle(&bundle);

        for logical in 1..=3_u32 {
            let call = mk_call("orders.create", b"{}");
            let err = pipeline
                .invoke(PipelineRequest::new(&ctx, &call, &invoker, &empty, "POST", "/orders"))
                .await
                .expect_err("handler keeps failing");
            assert_eq!(err.code(), "INVOKER_FAILURE", "logical call {logical} reached the handler");
            assert_eq!(
                calls.load(Ordering::SeqCst),
                logical * 3,
                "logical call {logical} burned its own attempts only"
            );
        }

        // Only now (3 logical failures recorded) the breaker is open:
        // the next call fails fast without touching the handler. If
        // recording were per attempt, it would have opened during
        // the very first logical call.
        let call = mk_call("orders.create", b"{}");
        let rejected = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &invoker, &empty, "POST", "/orders"))
            .await
            .expect("global breaker opens as a 503 output");
        assert_eq!(rejected.status, 503, "open global breaker maps to 503");
        assert!(rejected.metadata.contains_key("Retry-After"), "open global breaker carries Retry-After: {:?}", rejected.metadata);
        assert_eq!(calls.load(Ordering::SeqCst), 9, "open breaker never reaches the handler");
    });
}

#[test]
fn pre_rate_rejection_returns_429_output_with_exact_headers() {
    run(async {
        let empty = BTreeMap::new();
        let ctx = context();
        let mut pipeline = Pipeline::new().with_pre_rate_limit(RateLimiter::new(1, 60_000));
        let call = mk_call("orders.create", b"{}");
        let first = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &Echo, &empty, "POST", "/orders"))
            .await
            .expect("first request passes the pre-rate limiter");
        assert_eq!(first.status, 200, "first request served");
        let second = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &Echo, &empty, "POST", "/orders"))
            .await
            .expect("second request is a terminal 429 output");
        assert_eq!(second.status, 429, "second request rate limited");
        assert_eq!(
            second.metadata.get("RateLimit").map(String::as_str),
            Some("limit=1, remaining=0, reset=60"),
            "exact reset header from the limiter window"
        );
        assert_eq!(
            second.metadata.get("Retry-After").map(String::as_str),
            Some("60"),
            "exact retry-after from the limiter window"
        );
        let body = String::from_utf8_lossy(&second.payload);
        assert!(body.contains("RES_RATE_LIMITED"), "429 body keeps the stable code: {body}");
    });
}

#[derive(Debug)]
struct SubjectAuth;
impl orion_server::AuthHook for SubjectAuth {
    fn authenticate(&self, headers: &BTreeMap<String, String>) -> Result<Option<String>, DomainError> {
        Ok(headers.get("x-subject").cloned())
    }
}

#[test]
fn token_bucket_denies_after_burst_and_skips_anonymous() {
    run(async {
        let ctx = context();
        let empty = BTreeMap::new();
        let auth = BTreeMap::from([(String::from("x-subject"), String::from("svc-a"))]);
        let bucket = TokenBucketLimiter::new(TokensPerSecond::new(0), BurstTokens::new(1));
        let mut pipeline = Pipeline::new().with_auth(Box::new(SubjectAuth)).with_token_bucket(bucket);
        let call = mk_call("orders.create", b"{}");
        let req = PipelineRequest::new(&ctx, &call, &Echo, &auth, "POST", "/orders");
        assert_eq!(pipeline.invoke(req).await.expect("burst token").status, 200);
        let req2 = PipelineRequest::new(&ctx, &call, &Echo, &auth, "POST", "/orders");
        let limited = pipeline.invoke(req2).await.expect("empty bucket is a 429 output");
        assert_eq!(limited.status, 429, "token bucket denial maps to 429");
        assert!(limited.metadata.contains_key("Retry-After"), "token bucket denial carries Retry-After: {:?}", limited.metadata);
        // Anonymous calls carry no subject and are not charged.
        let anon = PipelineRequest::new(&ctx, &call, &Echo, &empty, "POST", "/orders");
        assert_eq!(pipeline.invoke(anon).await.expect("anonymous skipped").status, 200);
    });
}

#[test]
fn sliding_window_denies_inside_window_and_opt_out_is_unlimited() {
    run(async {
        let ctx = context();
        let auth = BTreeMap::from([(String::from("x-subject"), String::from("svc-a"))]);
        let call = mk_call("orders.create", b"{}");
        let mut limited = Pipeline::new()
            .with_auth(Box::new(SubjectAuth))
            .with_sliding_window(SlidingWindowLimiter::new(1, 60_000));
        let first = PipelineRequest::new(&ctx, &call, &Echo, &auth, "POST", "/orders");
        assert_eq!(limited.invoke(first).await.expect("first in window").status, 200);
        let second = PipelineRequest::new(&ctx, &call, &Echo, &auth, "POST", "/orders");
        let denied = limited.invoke(second).await.expect("window full is a 429 output");
        assert_eq!(denied.status, 429, "sliding denial maps to 429");
        assert_eq!(denied.metadata.get("RateLimit-Limit").map(String::as_str), Some("1"), "sliding denial carries the limit");
        // Without either limiter configured, nothing changes (opt-out = unlimited).
        let mut plain = Pipeline::new().with_auth(Box::new(SubjectAuth));
        for _ in 0..3 {
            let req = PipelineRequest::new(&ctx, &call, &Echo, &auth, "POST", "/orders");
            assert_eq!(plain.invoke(req).await.expect("unlimited without wiring").status, 200);
        }
    });
}

#[derive(Debug)]
struct InvalidFailer;

impl OperationInvoker for InvalidFailer {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async {
            Err(DomainError::new(ErrorKind::InvalidInput, "BAD_INPUT", "bad input detail"))
        })
    }
}

#[test]
fn error_chain_levels_resolve_route_then_group_then_global_then_default() {
    run(async {
        let ctx = context();
        let empty = BTreeMap::new();
        let call = mk_call("orders.create", b"{}");
        // Route slot wins over group/global/default.
        let table = RouteTable::new()
            .group("g", RoutePolicy::new().with_error_chain(
                ErrorRecoveryChain::new().with_route(499).with_group(498).with_global(497).with_default(496),
            ))
            .route("/orders", "g");
        let mut routed = Pipeline::new()
            .with_route_table(table)
            .with_error_chain(ErrorRecoveryChain::new().with_global(497).with_default(496));
        let req = PipelineRequest::new(&ctx, &call, &InvalidFailer, &empty, "POST", "/orders");
        let out = routed.invoke(req).await.expect("route level maps the status");
        assert_eq!(out.status, 499, "route slot wins");
        let body = String::from_utf8_lossy(&out.payload);
        assert!(body.contains("\"code\":\"BAD_INPUT\""), "stable code survives: {body}");
        assert!(body.contains("\"detail\":\"bad input detail\""), "detail survives: {body}");
        // Group slot wins when the route slot is absent.
        let table2 = RouteTable::new()
            .group("g", RoutePolicy::new().with_error_chain(ErrorRecoveryChain::new().with_group(498)))
            .route("/orders", "g");
        let mut grouped = Pipeline::new().with_route_table(table2);
        let req2 = PipelineRequest::new(&ctx, &call, &InvalidFailer, &empty, "POST", "/orders");
        assert_eq!(grouped.invoke(req2).await.expect("group level").status, 498, "group slot wins over fallback");
        // Global and default slots on the pipeline itself.
        let mut global = Pipeline::new().with_error_chain(ErrorRecoveryChain::new().with_global(497).with_default(496));
        let req3 = PipelineRequest::new(&ctx, &call, &InvalidFailer, &empty, "POST", "/orders");
        assert_eq!(global.invoke(req3).await.expect("global level").status, 497, "global slot wins over default");
        let mut defaulted = Pipeline::new().with_error_chain(ErrorRecoveryChain::new().with_default(496));
        let req4 = PipelineRequest::new(&ctx, &call, &InvalidFailer, &empty, "POST", "/orders");
        assert_eq!(defaulted.invoke(req4).await.expect("default level").status, 496, "default slot wins over kind");
        // Without any chain the plain error path is unchanged.
        let mut plain = Pipeline::new();
        let req5 = PipelineRequest::new(&ctx, &call, &InvalidFailer, &empty, "POST", "/orders");
        let err = plain.invoke(req5).await.expect_err("no chain keeps the error");
        assert_eq!(err.code(), "BAD_INPUT", "fallback keeps the typed error");
    });
}

#[test]
fn shared_token_bucket_spans_pipeline_instances() {
    run(async {
        let ctx = context();
        let auth = BTreeMap::from([(String::from("x-subject"), String::from("svc-a"))]);
        let call = mk_call("orders.create", b"{}");
        let bundle = SharedGuards::new()
            .with_token_bucket_limiter(TokenBucketLimiter::new(TokensPerSecond::new(0), BurstTokens::new(1)))
            .with_sliding_window_limiter(SlidingWindowLimiter::new(1, 60_000));
        let mut first = Pipeline::new().with_auth(Box::new(SubjectAuth)).with_shared_bundle(&bundle);
        let req = PipelineRequest::new(&ctx, &call, &Echo, &auth, "POST", "/orders");
        assert_eq!(first.invoke(req).await.expect("first instance consumes").status, 200);
        let mut second = Pipeline::new().with_auth(Box::new(SubjectAuth)).with_shared_bundle(&bundle);
        let req2 = PipelineRequest::new(&ctx, &call, &Echo, &auth, "POST", "/orders");
        let denied = second.invoke(req2).await.expect("shared bucket denial is a 429 output");
        assert_eq!(denied.status, 429, "shared bundle spans pipeline instances");
    });
}

