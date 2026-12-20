//! Behavioral scenarios for the canonical seven-stage operation pipeline.

use std::collections::BTreeMap;

use orion_contracts::{
    BoxFuture, CancellationToken, CallContext, CorrelationId, DomainError, ErrorKind, OperationCall,
    OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency, TenantScope, Uuid,
};
use orion_facade::{
    AuthHook, RouteGuard, Pipeline, PipelineRequest,
};
use orion_resilience::{Bulkhead, TripGate, IdempotencyGuard, RateLimiter};
use orion_security::AllowedHosts;
use orion_runtime::PipelineStage;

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

#[derive(Debug)]
struct DenyAuth;

impl AuthHook for DenyAuth {
    fn authenticate(&self, _headers: &BTreeMap<String, String>) -> Result<Option<String>, DomainError> {
        Ok(Some(String::from("alice")))
    }
}

#[derive(Debug)]
struct DenyGuard;

impl RouteGuard for DenyGuard {
    fn authorize(&self, _subject: Option<&str>, _permission: &str) -> Result<(), DomainError> {
        Err(DomainError::new(
            ErrorKind::Forbidden,
            "GUARD_DENIED",
            "permission denied",
        ))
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

fn call(operation: &str, payload: &[u8]) -> OperationCall {
    OperationCall {
        operation: operation.to_owned(),
        payload: payload.to_vec(),
        metadata: BTreeMap::new(),
    }
}

fn headers() -> BTreeMap<String, String> {
    BTreeMap::new()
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
fn happy_path_executes_all_seven_stages_in_order() {
    run(async {
        let invoker = EchoInvoker;
        let ctx = context();
        let call = call("orders.create", b"payload");
        let hdrs = headers();
        let request = PipelineRequest::new(&ctx, &call, &invoker, &hdrs, "POST", "/orders");
        let mut pipeline = Pipeline::new();
        let output = pipeline
            .invoke(request)
            .await
            .expect("pipeline succeeds");
        assert_eq!(output.payload, b"payload");
        assert_eq!(
            pipeline.stages(),
            &[
                PipelineStage::Ingress,
                PipelineStage::Security,
                PipelineStage::Auth,
                PipelineStage::AccessGate,
                PipelineStage::Resilience,
                PipelineStage::Handler,
                PipelineStage::Egress,
            ]
        );
    });
}

#[test]
fn cancelled_context_short_circuits_before_stage_one() {
    run(async {
        let invoker = EchoInvoker;
        let ctx = context();
        ctx.cancellation().cancel();
        let call = call("orders.create", b"x");
        let hdrs = headers();
        let request = PipelineRequest::new(&ctx, &call, &invoker, &hdrs, "POST", "/orders");
        let mut pipeline = Pipeline::new();
        let err = pipeline.invoke(request).await.expect_err("cancelled");
        assert_eq!(err.kind(), ErrorKind::Cancelled);
        assert_eq!(pipeline.stages().len(), 0);
    });
}

#[test]
fn untrusted_host_is_rejected_at_edge() {
    run(async {
        let invoker = EchoInvoker;
        let ctx = context();
        let call = call("orders.create", b"x");
        let hdrs = headers();
        let hosts = AllowedHosts::new(["api.example.com"]);
        let request = PipelineRequest::new(&ctx, &call, &invoker, &hdrs, "POST", "/orders")
            .with_host("evil.example.org");
        let mut pipeline = Pipeline::new().with_allowed_hosts(hosts);
        let err = pipeline.invoke(request).await.expect_err("host rejected");
        assert_eq!(err.kind(), ErrorKind::Forbidden);
    });
}

#[test]
fn crlf_header_is_rejected_at_edge() {
    run(async {
        let invoker = EchoInvoker;
        let ctx = context();
        let call = call("orders.create", b"x");
        let mut hdrs = headers();
        hdrs.insert(String::from("x-tenant"), String::from("a\r\nb"));
        let request = PipelineRequest::new(&ctx, &call, &invoker, &hdrs, "POST", "/orders");
        let mut pipeline = Pipeline::new();
        let err = pipeline.invoke(request).await.expect_err("crlf rejected");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    });
}

#[test]
fn non_canonical_path_is_rejected() {
    run(async {
        let invoker = EchoInvoker;
        let ctx = context();
        let call = call("orders.get", b"");
        let hdrs = headers();
        let request = PipelineRequest::new(&ctx, &call, &invoker, &hdrs, "GET", "/a/../b");
        let mut pipeline = Pipeline::new();
        let err = pipeline.invoke(request).await.expect_err("path rejected");
        assert_eq!(err.code(), "SEC_INVALID_URL");
    });
}

#[test]
fn skip_path_bypasses_auth_and_guard() {
    run(async {
        let invoker = EchoInvoker;
        let ctx = context();
        let call = call("health.get", b"ok");
        let hdrs = headers();
        let request = PipelineRequest::new(&ctx, &call, &invoker, &hdrs, "GET", "/public/health");
        let mut pipeline = Pipeline::new()
            .with_skip_path("/public")
            .with_auth(Box::new(DenyAuth))
            .with_guard(Box::new(DenyGuard));
        let output = pipeline.invoke(request).await.expect("skipped");
        assert_eq!(output.payload, b"ok");
    });
}

#[test]
fn encoded_traversal_cannot_bypass_a_skip_path() {
    run(async {
        let invoker = EchoInvoker;
        let ctx = context();
        let call = call("health.get", b"ok");
        let hdrs = headers();
        let request = PipelineRequest::new(
            &ctx,
            &call,
            &invoker,
            &hdrs,
            "GET",
            "/public/%2e%2e/admin",
        );
        let mut pipeline = Pipeline::new()
            .with_skip_path("/public")
            .with_auth(Box::new(DenyAuth))
            .with_guard(Box::new(DenyGuard));
        assert!(pipeline.invoke(request).await.is_err());
    });
}

#[test]
fn double_encoded_traversal_is_rejected_even_on_skip_paths() {
    run(async {
        let invoker = EchoInvoker;
        let ctx = context();
        let call = call("health.get", b"ok");
        let hdrs = headers();
        let request = PipelineRequest::new(
            &ctx,
            &call,
            &invoker,
            &hdrs,
            "GET",
            "/public/%252e%252e/admin",
        );
        let mut pipeline = Pipeline::new()
            .with_skip_path("/public")
            .with_auth(Box::new(DenyAuth))
            .with_guard(Box::new(DenyGuard));
        assert!(pipeline.invoke(request).await.is_err());
    });
}

#[test]
fn declarative_chain_without_removes_a_stage() {
    run(async {
        let invoker = EchoInvoker;
        let ctx = context();
        let call = call("orders.create", b"ok");
        let hdrs = headers();
        let mut chain = orion_runtime::StageChain::new();
        chain.without("guard").expect("remove guard");
        let request = PipelineRequest::new(&ctx, &call, &invoker, &hdrs, "POST", "/orders");
        let mut pipeline = Pipeline::new()
            .with_chain(&chain)
            .with_guard(Box::new(DenyGuard));
        let output = pipeline.invoke(request).await.expect("guard removed");
        assert_eq!(output.payload, b"ok");
        assert!(!pipeline.stages().contains(&PipelineStage::AccessGate));
    });
}

#[test]
fn declarative_chain_custom_hook_short_circuits() {
    use orion_facade::StageHook;
    use orion_runtime::ChainDecision;

    #[derive(Debug)]
    struct DenyHook;
    impl StageHook for DenyHook {
        fn name(&self) -> &'static str {
            "pre-guard"
        }
        fn execute(
            &self,
            _ctx: &orion_contracts::CallContext,
        ) -> Result<orion_runtime::ChainDecision, orion_contracts::DomainError> {
            Ok(ChainDecision::ShortCircuit(403))
        }
    }

    run(async {
        let invoker = EchoInvoker;
        let ctx = context();
        let call = call("orders.create", b"x");
        let hdrs = headers();
        let mut chain = orion_runtime::StageChain::new();
        chain.insert_before("guard", "pre-guard").expect("insert");
        let request = PipelineRequest::new(&ctx, &call, &invoker, &hdrs, "POST", "/orders");
        let mut pipeline = Pipeline::new()
            .with_chain(&chain)
            .with_stage_hook(Box::new(DenyHook));
        let output = pipeline.invoke(request).await.expect("early response");
        assert_eq!(output.status, 403);
        assert_eq!(output.payload.len(), 0);
        assert!(!pipeline.stages().contains(&PipelineStage::Handler));
    });
}

#[test]
fn declarative_chain_skip_paths_reach_the_pipeline() {
    run(async {
        let invoker = EchoInvoker;
        let ctx = context();
        let call = call("health.get", b"ok");
        let hdrs = headers();
        let chain = orion_runtime::StageChain::new()
            .with_skip_paths(["/public"]);
        assert!(chain.validate().is_ok());
        let request = PipelineRequest::new(&ctx, &call, &invoker, &hdrs, "GET", "/public/health");
        let mut pipeline = Pipeline::new()
            .with_chain(&chain)
            .with_auth(Box::new(DenyAuth))
            .with_guard(Box::new(DenyGuard));
        let output = pipeline.invoke(request).await.expect("chain bypass");
        assert_eq!(output.payload, b"ok");
    });
}

#[test]
fn guard_denial_short_circuits_handler() {
    run(async {
        let invoker = EchoInvoker;
        let ctx = context();
        let call = call("orders.create", b"x");
        let hdrs = headers();
        let request = PipelineRequest::new(&ctx, &call, &invoker, &hdrs, "POST", "/orders");
        let mut pipeline = Pipeline::new()
            .with_auth(Box::new(DenyAuth))
            .with_guard(Box::new(DenyGuard));
        let err = pipeline.invoke(request).await.expect_err("denied");
        assert_eq!(err.kind(), ErrorKind::Forbidden);
        assert!(!pipeline.stages().contains(&PipelineStage::Handler));
    });
}

#[test]
fn pre_auth_rate_limit_rejects_second_call() {
    run(async {
        let invoker = EchoInvoker;
        let ctx = context();
        let call = call("orders.create", b"x");
        let hdrs = headers();
        let mut pipeline = Pipeline::new().with_pre_rate_limit(RateLimiter::new(1, 60_000));
        let first = PipelineRequest::new(&ctx, &call, &invoker, &hdrs, "POST", "/orders")
            .with_client_ip("203.0.113.7");
        pipeline.invoke(first).await.expect("first allowed");
        let second = PipelineRequest::new(&ctx, &call, &invoker, &hdrs, "POST", "/orders")
            .with_client_ip("203.0.113.7");
        let limited = pipeline.invoke(second).await.expect("second rejected as terminal 429");
        assert_eq!(limited.status, 429, "pre-rate rejection is a 429 output");
    });
}

#[test]
fn circuit_breaker_opens_after_server_failure() {
    run(async {
        let invoker = FailingInvoker;
        let ctx = context();
        let call = call("orders.create", b"x");
        let hdrs = headers();
        let mut pipeline = Pipeline::new().with_breaker(TripGate::new(1, 60_000));
        let first = PipelineRequest::new(&ctx, &call, &invoker, &hdrs, "POST", "/orders");
        let err = pipeline.invoke(first).await.expect_err("operation fails");
        assert_eq!(err.kind(), ErrorKind::Internal);
        assert_eq!(err.message(), "internal operation failure");
        let second = PipelineRequest::new(&ctx, &call, &invoker, &hdrs, "POST", "/orders");
        let rejected = pipeline.invoke(second).await.expect("open global breaker is a 503 output");
        assert_eq!(rejected.status, 503, "open global breaker maps to 503");
        assert!(rejected.metadata.contains_key("Retry-After"), "open global breaker carries Retry-After: {:?}", rejected.metadata);
        assert!(!pipeline.stages().contains(&PipelineStage::Handler));
    });
}

#[test]
fn full_bulkhead_rejects_before_dispatch() {
    run(async {
        let invoker = EchoInvoker;
        let ctx = context();
        let call = call("orders.create", b"x");
        let hdrs = headers();
        let request = PipelineRequest::new(&ctx, &call, &invoker, &hdrs, "POST", "/orders");
        let mut pipeline = Pipeline::new().with_bulkhead(Bulkhead::new(0));
        let err = pipeline.invoke(request).await.expect_err("bulkhead full");
        assert_eq!(err.kind(), ErrorKind::Unavailable);
        assert!(!pipeline.stages().contains(&PipelineStage::Handler));
    });
}

#[test]
fn idempotency_replays_cached_response_without_dispatch() {
    run(async {
        let invoker = EchoInvoker;
        let ctx = context();
        let call = call("orders.create", b"same-payload");
        let hdrs = BTreeMap::from([(String::from("idempotency-key"), String::from("stages-1"))]);
        let mut pipeline = Pipeline::new().with_idempotency(IdempotencyGuard::new(60_000));
        let first = PipelineRequest::new(&ctx, &call, &invoker, &hdrs, "POST", "/orders");
        let out = pipeline.invoke(first).await.expect("first");
        assert_eq!(out.payload, b"same-payload");
        let second = PipelineRequest::new(&ctx, &call, &invoker, &hdrs, "POST", "/orders");
        let out = pipeline.invoke(second).await.expect("replayed");
        assert_eq!(out.payload, b"same-payload");
        assert!(!pipeline.stages().contains(&PipelineStage::Handler));
    });
}

#[test]
fn cookie_csrf_check_blocks_state_change_without_token() {
    run(async {
        let invoker = EchoInvoker;
        let ctx = context();
        let call = call("orders.create", b"x");
        let mut hdrs = headers();
        hdrs.insert(String::from("cookie"), String::from("session=abc"));
        let request = PipelineRequest::new(&ctx, &call, &invoker, &hdrs, "POST", "/orders");
        let mut pipeline = Pipeline::new();
        let err = pipeline.invoke(request).await.expect_err("csrf");
        assert_eq!(err.kind(), ErrorKind::Forbidden);
    });
}

#[derive(Debug)]
struct InternalFailureInvoker;

impl OperationInvoker for InternalFailureInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async {
            Err(DomainError::new(
                ErrorKind::Internal,
                "DOWNSTREAM_DOWN",
                "backend failed",
            ))
        })
    }
}

#[test]
fn pipeline_breaker_observer_records_open_transition() {
    use orion_resilience::{TripPhase, TripGate, TransitionCounter};

    run(async {
        let counter = std::sync::Arc::new(TransitionCounter::new());
        let observer: std::sync::Arc<dyn orion_resilience::BreakerObserver> =
            std::sync::Arc::<TransitionCounter>::clone(&counter);
        let mut pipeline = Pipeline::new()
            .with_breaker(TripGate::new(1, 60_000))
            .with_breaker_observer(observer);
        let ctx = context();
        let c = call("orders.create", b"{}");
        let hdrs = headers();
        let invoker = InternalFailureInvoker;
        let err = pipeline
            .invoke(PipelineRequest::new(&ctx, &c, &invoker, &hdrs, "POST", "/orders"))
            .await
            .expect_err("internal failure trips breaker");
        assert_eq!(err.code(), "DOWNSTREAM_DOWN");
        assert_eq!(counter.state(), TripPhase::Open);
        assert_eq!(counter.transitions_total(), 1);
    });
}

