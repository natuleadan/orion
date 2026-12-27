#![cfg(feature = "resilience")]
#![allow(missing_docs, reason = "integration test")]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, Clock, CorrelationId, DomainError, EntropySource,
    ErrorKind, OperationCall, OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency,
    TenantScope, Uuid,
};
use orion_harness::harness::{FaultInjectingPort, HarnessClock, HarnessEntropy, HarnessFault};
use orion_harness::TestHarness; use orion_server::{Pipeline, PipelineRequest};
use orion_resilience::RetryPolicy;
use tokio::sync::Mutex;

#[derive(Debug)]
struct NodeC {
    attempts: AtomicUsize,
}

impl OperationInvoker for NodeC {
    fn invoke<'a>(
        &'a self,
        ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            let attempt = self.attempts.fetch_add(1, Ordering::SeqCst) + 1;
            if attempt == 1 {
                return Err(DomainError::new(
                    ErrorKind::Unavailable,
                    "NODE_C_TRANSIENT",
                    "transient upstream blip",
                ));
            }
            let mut metadata = BTreeMap::new();
            metadata.insert(
                String::from("x-correlation-id"),
                format!("{:?}", ctx.correlation_id()),
            );
            metadata.insert(
                String::from("x-tenant"),
                format!("{:?}", ctx.tenant()),
            );
            Ok(OperationOutput {
                status: 200,
                payload: call.payload,
                metadata,
            })
        })
    }
}

#[derive(Debug)]
struct NodeB {
    downstream: Arc<Mutex<Pipeline>>,
    c: Arc<NodeC>,
}

impl OperationInvoker for NodeB {
    fn invoke<'a>(
        &'a self,
        ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            let empty = BTreeMap::new();
            let req = PipelineRequest::new(ctx, &call, self.c.as_ref(), &empty, "GET", "/mesh/orders");
            let mut guard = self.downstream.lock().await;
            guard.invoke(req).await
        })
    }
}

#[test]
fn harness_clock_entropy_and_fault_injection_are_isolated_and_deterministic() {
    let base_clock = HarnessClock::new(50_000);
    let mut entropy_a = HarnessEntropy::new(0x1234_5678);
    let mut entropy_b = HarnessEntropy::new(0x1234_5678);

    let mut h1 = TestHarness::new()
        .with_clock(&base_clock)
        .with_entropy(&mut entropy_a);
    let mut h2 = TestHarness::new()
        .with_clock(&base_clock)
        .with_entropy(&mut entropy_b);

    h1.advance_ms(250);
    assert_eq!(h1.now_ms(), 50_250);
    assert_eq!(h2.now_ms(), 50_000, "clock advance must stay isolated");
    assert_eq!(base_clock.now_millis(), 50_000);

    let mut buf1 = [0_u8; 16];
    let mut buf2 = [0_u8; 16];
    h1.fill_entropy(&mut buf1);
    h2.fill_entropy(&mut buf2);
    assert_eq!(buf1, buf2, "equal seed produces identical stream");

    let mut direct = HarnessEntropy::new(99);
    let mut direct_bytes = [0_u8; 8];
    direct.fill_bytes(&mut direct_bytes);
    assert_ne!(direct_bytes, [0_u8; 8]);

    let fault = FaultInjectingPort::new(HarnessFault::Cut { at_call: 2 });
    assert_eq!(fault.calls(), 0);
    assert_eq!(fault.apply(b"ping").expect("call 1"), b"ping");
    assert!(fault.apply(b"ping").is_err(), "call 2 cuts");
    assert_eq!(fault.calls(), 2);
}

#[tokio::test]
async fn in_memory_mesh_chain_propagates_context_and_recovers_via_retry() {
    let node_c = Arc::new(NodeC {
        attempts: AtomicUsize::new(0),
    });
    let pipeline_b_to_c = Arc::new(Mutex::new(
        Pipeline::new().with_retry(RetryPolicy::new(2, 0, 0)),
    ));
    let node_b = Arc::new(NodeB {
        downstream: pipeline_b_to_c,
        c: Arc::clone(&node_c),
    });
    let mut pipeline_a_to_b = Pipeline::new();

    let corr = CorrelationId::new(Uuid::from_bytes([0xAB; 16]));
    let tenant = TenantScope::Tenant(Uuid::from_bytes([0xCD; 16]));
    let ctx = CallContext::new(
        tenant,
        corr,
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Authenticated,
    );
    let call = OperationCall {
        operation: String::from("GET /mesh/orders"),
        payload: b"ok".to_vec(),
        metadata: BTreeMap::new(),
    };
    let empty = BTreeMap::new();
    let req = PipelineRequest::new(&ctx, &call, node_b.as_ref(), &empty, "GET", "/mesh/orders");

    let out = pipeline_a_to_b
        .invoke(req)
        .await
        .expect("mesh A->B->C recovers on retry");
    assert_eq!(out.status, 200);
    assert_eq!(out.payload, b"ok");
    assert_eq!(
        out.metadata.get("x-correlation-id").map(String::as_str),
        Some(format!("{corr:?}")).as_deref()
    );
    assert_eq!(
        out.metadata.get("x-tenant").map(String::as_str),
        Some(format!("{tenant:?}")).as_deref()
    );
    assert_eq!(node_c.attempts.load(Ordering::SeqCst), 2);

    let mut harness = TestHarness::new();
    harness.spawn_tracked(async {});
    harness.shutdown().await;
}
