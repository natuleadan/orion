//! Per-method timeout table application through the local gRPC transport.

use std::collections::BTreeMap;

use orion_contracts::{
    CallContext, CancellationToken, CorrelationId, ProjectionRole, ReadConsistency, TenantScope,
};
use orion_contracts::test_util::AtomicClock;
use orion_transport_grpc::{DEFAULT_INTERCEPTOR_CHAIN, LocalGrpcTransport};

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
