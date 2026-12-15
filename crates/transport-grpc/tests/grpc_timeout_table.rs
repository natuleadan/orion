//! Per-method timeout table application through the local gRPC transport.

use std::collections::BTreeMap;
use std::sync::Arc;

use orion_contracts::{
    CallContext, CancellationToken, CorrelationId, ProjectionRole, ReadConsistency, TenantScope,
};
use orion_contracts::test_util::AtomicClock;
use orion_contracts::{OperationCall, OperationInvoker, OutboundGrpcPort};
use orion_transport_grpc::{
    DEFAULT_INTERCEPTOR_CHAIN, GrpcInterceptor, GrpcInterceptorChain, GrpcResilience, GrpcService,
    GrpcServiceInvoker, GrpcStatus, LocalGrpcTransport, RegistryTransport, TypedGrpcClient,
    TypedGrpcRegistry,
};

static TABLE_CLOCK: AtomicClock = AtomicClock::new(1_000);

#[test]
fn method_timeout_table_applies_when_header_absent_and_header_wins() {
    use orion_transport_grpc::MethodTimeouts;

    static TABLE: std::sync::OnceLock<MethodTimeouts> = std::sync::OnceLock::new();
    let table = TABLE.get_or_init(|| {
        let mut timeouts = MethodTimeouts::new(3_000);
        timeouts.insert("/orion.v1.Orders/Create", 10);
        timeouts
    });
    let transport = LocalGrpcTransport::with_clock(&TABLE_CLOCK, &DEFAULT_INTERCEPTOR_CHAIN)
        .with_method_timeouts(table);
    let ctx = CallContext::new(
        TenantScope::Global,
        CorrelationId::default(),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Public,
    );
    let call = |timeout: Option<&str>| orion_contracts::OperationCall {
        operation: String::from("/orion.v1.Orders/Create"),
        payload: b"ok".to_vec(),
        metadata: timeout
            .map(|value| BTreeMap::from([(String::from("grpc-timeout"), String::from(value))]))
            .unwrap_or_default(),
    };
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    let mut without_header = core::pin::pin!(transport.invoke_unary_at(&ctx, call(None), 0));
    let std::task::Poll::Ready(res) = without_header.as_mut().poll(&mut cx) else {
        panic!("expected ready");
    };
    assert_eq!(res.expect_err("table deadline").code(), "GRPC_DEADLINE_EXCEEDED");
    let mut with_header = core::pin::pin!(transport.invoke_unary_at(&ctx, call(Some("5S")), 0));
    let std::task::Poll::Ready(res) = with_header.as_mut().poll(&mut cx) else {
        panic!("expected ready");
    };
    assert_eq!(res.expect("header timeout wins over table").status, 200);
}


fn poll_once<F: std::future::Future>(fut: F) -> F::Output {
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    match std::pin::pin!(fut).poll(&mut cx) {
        std::task::Poll::Ready(out) => out,
        std::task::Poll::Pending => panic!("future unexpectedly yielded Pending"),
    }
}

#[derive(Debug)]
struct SlowService;

impl GrpcService for SlowService {
    const SERVICE_NAME: &'static str = "orion.v1.Slow";

    fn handle(
        &self,
        _method: &str,
        payload: &[u8],
        _metadata: &BTreeMap<String, String>,
    ) -> Result<Vec<u8>, GrpcStatus> {
        std::thread::sleep(std::time::Duration::from_millis(30));
        Ok(payload.to_vec())
    }
}

#[derive(Debug)]
struct FailService;

impl GrpcService for FailService {
    const SERVICE_NAME: &'static str = "orion.v1.Fail";

    fn handle(
        &self,
        _method: &str,
        _payload: &[u8],
        _metadata: &BTreeMap<String, String>,
    ) -> Result<Vec<u8>, GrpcStatus> {
        Err(GrpcStatus::Internal)
    }
}

fn registry_ctx() -> CallContext {
    CallContext::new(
        TenantScope::Global,
        CorrelationId::default(),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Public,
    )
}

#[test]
fn server_method_timeouts_enforce_deadline_and_header_overrides_table() {
    use orion_transport_grpc::MethodTimeouts;

    let mut registry = TypedGrpcRegistry::new().with_method_timeouts(MethodTimeouts::new(5));
    registry.register(SlowService);
    let invoker = GrpcServiceInvoker::new(Arc::new(registry));
    let ctx = registry_ctx();
    let slow_call = OperationCall {
        operation: String::from("/orion.v1.Slow/Ping"),
        payload: b"ok".to_vec(),
        metadata: BTreeMap::new(),
    };
    let err = poll_once(invoker.invoke(&ctx, slow_call)).expect_err("table deadline must fire");
    assert_eq!(err.code(), "GRPC_DEADLINE_EXCEEDED");
    let header_call = OperationCall {
        operation: String::from("/orion.v1.Slow/Ping"),
        payload: b"ok".to_vec(),
        metadata: BTreeMap::from([(String::from("grpc-timeout"), String::from("60S"))]),
    };
    let ok = poll_once(invoker.invoke(&ctx, header_call)).expect("header budget wins over table");
    assert_eq!(ok.payload, b"ok");
}

#[test]
fn registry_breaker_drops_after_sustained_failures() {
    let mut registry =
        TypedGrpcRegistry::new().with_resilience(Arc::new(GrpcResilience::new(7)));
    registry.register(FailService);
    let mut saw_unavailable = false;
    for _ in 0..60 {
        let mut metadata = BTreeMap::new();
        match registry.handle("orion.v1.Fail", "Boom", b"", &mut metadata) {
            Err(GrpcStatus::Unavailable) => {
                saw_unavailable = true;
                break;
            }
            Err(GrpcStatus::Internal) => {}
            other => panic!("unexpected outcome {other:?}"),
        }
    }
    assert!(saw_unavailable, "error-pressure breaker must eventually drop the method");
}

#[test]
fn client_breaker_drops_after_sustained_failures() {
    let mut registry = TypedGrpcRegistry::new();
    registry.register(FailService);
    let port: Arc<dyn OutboundGrpcPort> = Arc::new(RegistryTransport::new(Arc::new(registry)));
    let client = TypedGrpcClient::<FailService>::new(port).with_error_pressure_breaker(7);
    let ctx = registry_ctx();
    let mut saw_unavailable = false;
    for _ in 0..60 {
        match poll_once(client.call(&ctx, "Boom", Vec::new(), BTreeMap::new())) {
            Err(error) if error.code() == "GRPC_UNAVAILABLE" => {
                saw_unavailable = true;
                break;
            }
            Err(error) if error.code() == "GRPC_INTERNAL" => {}
            other => panic!("unexpected outcome {other:?}"),
        }
    }
    assert!(saw_unavailable, "client error-pressure breaker must eventually drop the method");
}

struct Recorder {
    calls: std::sync::Mutex<Vec<(String, GrpcStatus, u64)>>,
}

static RECORDER: Recorder = Recorder {
    calls: std::sync::Mutex::new(Vec::new()),
};
static RESULT_CHAIN: GrpcInterceptorChain<'static> = GrpcInterceptorChain::new(&[&RECORDER]);

impl GrpcInterceptor for Recorder {
    fn on_metadata(
        &self,
        _method: &str,
        _metadata: &mut BTreeMap<String, String>,
    ) -> Result<(), GrpcStatus> {
        Ok(())
    }

    fn on_result(&self, method: &str, status: GrpcStatus, elapsed_ms: u64) {
        self.calls
            .lock()
            .expect("recorder lock")
            .push((String::from(method), status, elapsed_ms));
    }
}

#[test]
fn interceptor_result_stage_observes_registry_outcomes() {
    let mut registry = TypedGrpcRegistry::new().with_interceptor_chain(&RESULT_CHAIN);
    registry.register(SlowService);
    let mut metadata = BTreeMap::new();
    registry
        .handle("orion.v1.Slow", "Ping", b"hi", &mut metadata)
        .expect("call succeeds");
    let calls = RECORDER.calls.lock().expect("recorder lock");
    assert!(
        calls.iter().any(|(method, status, _)| method == "/orion.v1.Slow/Ping" && *status == GrpcStatus::Ok),
        "result stage must observe the completed call: {calls:?}"
    );
}

#[test]
fn over_budget_calls_record_deadline_exceeded_and_trip_the_registry_breaker() {
    use orion_transport_grpc::MethodTimeouts;

    let mut registry = TypedGrpcRegistry::new()
        .with_method_timeouts(MethodTimeouts::new(5))
        .with_resilience(Arc::new(GrpcResilience::new(7)));
    registry.register(SlowService);
    let mut saw_deadline = false;
    let mut saw_unavailable = false;
    for _ in 0..80 {
        let mut metadata = BTreeMap::new();
        match registry.handle("orion.v1.Slow", "Ping", b"ok", &mut metadata) {
            Err(GrpcStatus::DeadlineExceeded) => saw_deadline = true,
            Err(GrpcStatus::Unavailable) => {
                saw_unavailable = true;
                break;
            }
            other => panic!("unexpected outcome {other:?}"),
        }
    }
    assert!(saw_deadline, "over-budget calls surface DeadlineExceeded");
    assert!(saw_unavailable, "timeout failures must eventually trip the breaker instead of recording Ok");
}
