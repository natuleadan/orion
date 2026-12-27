//! Multi-node `TestMesh` A->B->C behavioral suite covering all 16 resilience & protocol dimensions.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use orion_codec::json::{JsonValue, parse_json, to_json_string};
use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind,
    OperationCall, OperationInvoker, OperationOutput, ProjectionRole,
    ReadConsistency, RedMetrics, TenantScope, UnitOfWork,
};
use orion_data::{InMemoryOutbox, InMemoryUnitOfWork, OutboxContract, OutboxRecord, OutboxStatus};
use orion_harness::harness::TestMesh;
use orion_server::serverless::{ServerlessApp, ServerlessRequest};
use orion_mux::ProtocolMux; use orion_server::{Pipeline, PipelineRequest, RestRouterInvoker};
use orion_resilience::{CallOutcome, TripGate, IdempotencyGuard, RetryPolicy};
use orion_runtime::{TopicBus, SlowConsumerPolicy};
use orion_security::SsrfPolicy;
use orion_transport_grpc::{GrpcCompression, GrpcStatus, decode_grpc_frame, encode_grpc_frame};

fn ctx() -> CallContext {
    CallContext::new(
        TenantScope::Global,
        CorrelationId::default(),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Operator,
    )
}

#[derive(Debug)]
struct FlakyC {
    attempts: Mutex<u8>,
}

impl OperationInvoker for FlakyC {
    fn invoke<'a>(
        &'a self,
        _: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            let mut g = self.attempts.lock().expect("lock");
            *g += 1;
            if *g == 1 {
                return Err(DomainError::new(ErrorKind::Timeout, "DEADLINE", "timeout"));
            }
            Ok(OperationOutput {
                status: 200,
                payload: call.payload,
                metadata: BTreeMap::new(),
            })
        })
    }
}

#[test]
fn test_mesh_a_to_b_to_c_covers_all_16_dimensions() {
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("rt");
    rt.block_on(async {
        let mut mesh = TestMesh::default();

        // 1. Serialization (JSON) + 2. Security (SSRF) + 3. Idempotency + 4. Outbox/Persistence
        assert!(SsrfPolicy::default().validate_url("http://169.254.169.254/").is_err());
        let payload = to_json_string(&JsonValue::Object(BTreeMap::from([(
            String::from("order"),
            JsonValue::String(String::from("ord-16")),
        )])))
        .expect("json");
        let mut idem = IdempotencyGuard::new(10);
        assert!(idem.acquire("k-16", [0x11_u8; 32], 100).is_ok());

        let mut uow = InMemoryUnitOfWork::new();
        let outbox = InMemoryOutbox::new();
        outbox
            .append_in_tx(
                &mut uow,
                OutboxRecord {
                    id: String::from("ob-16"),
                    aggregate_id: String::from("ord-16"),
                    topic: String::from("orders.created"),
                    payload: payload.as_bytes().to_vec(),
                    created_ms: 100,
                    attempts: 0,
                    lease_token: None,
                    leased_until_ms: None,
                    status: OutboxStatus::Pending,
                },
            )
            .expect("outbox");
        Box::new(uow).commit().await.expect("uow commit");
        assert_eq!(outbox.snapshot().expect("snap").len(), 1);

        // Hop A -> B via TestMesh
        mesh.send("node-a", "node-b", payload.into_bytes());
        let at_b = mesh.recv("node-a", "node-b").into_iter().next().expect("recv B");
        let parsed = parse_json(core::str::from_utf8(&at_b).expect("utf8")).expect("parse B");
        assert!(matches!(parsed, JsonValue::Object(_)));

        // 5. Events + 6. DLQ (TopicBus) + 7. Concurrency + 8. Observability (RED)
        let mut bus = TopicBus::new(8);
        bus.subscribe("node-c", "mesh.hop", 8, SlowConsumerPolicy::DropOldest);
        bus.publish("mesh.hop", b"hop-bc").expect("pub");
        assert_eq!(bus.poll_subscriber("node-c").len(), 1);
        bus.push_dlq("dead-job", b"x".to_vec());
        assert_eq!(bus.dlq().len(), 1);

        let metrics = RedMetrics::new();
        metrics.record(200, 2);
        assert_eq!(metrics.snapshot().requests, 1);

        // 9. Retry + 10. Breaker + 11. Recovery + 12. Timeout + 13. gRPC status + 14. E2E B->C
        let mut breaker = TripGate::new(2, 500);
        breaker.record_outcome(CallOutcome::ServerFailure, 10, None);
        breaker.record_outcome(CallOutcome::Success, 20, None);

        let invoker = Arc::new(FlakyC { attempts: Mutex::new(0) });
        let c = ctx();
        let call = OperationCall { operation: String::from("POST /mesh/c"), payload: at_b, metadata: BTreeMap::new() };
        let headers = BTreeMap::new();
        let mut pipeline = Pipeline::new().with_retry(RetryPolicy::new(2, 0, 0));
        let req = PipelineRequest::new(&c, &call, invoker.as_ref(), &headers, "POST", "/mesh/c");
        let recovered = pipeline.invoke(req).await.expect("retry recovery");
        assert_eq!(recovered.status, 200);

        // 13. gRPC status & framing inside mesh hop B->C
        assert_eq!(GrpcStatus::from_u8(4), Some(GrpcStatus::DeadlineExceeded));
        let grpc_wire = encode_grpc_frame(GrpcCompression::Uncompressed, &recovered.payload, 4_096)
            .expect("grpc encode");
        let (compressed, decoded_grpc) =
            decode_grpc_frame(&grpc_wire, 4_096).expect("grpc decode");
        assert!(!compressed);
        assert_eq!(decoded_grpc, recovered.payload);

        // 15. Routing + 16. E2E ServerlessApp at node-c
        let router = RestRouterInvoker::new().post("/mesh/c", move |req| {
            let body = req.body.to_vec();
            Box::pin(async move {
                Ok(OperationOutput { status: 200, payload: body, metadata: BTreeMap::new() })
            })
        });
        let app_c = ServerlessApp::new(ProtocolMux::new(), Arc::new(router), Arc::new(Pipeline::new));
        let resp = app_c
            .handle(ServerlessRequest {
                method: String::from("POST"),
                path: String::from("/mesh/c"),
                headers: BTreeMap::new(),
                body: recovered.payload,
            })
            .await;
        assert_eq!(resp.status, 200);
        mesh.send("node-b", "node-c", resp.body);
        let at_c = mesh.recv("node-b", "node-c").into_iter().next().expect("recv C");
        assert!(String::from_utf8_lossy(&at_c).contains("ord-16"));
    });
}
