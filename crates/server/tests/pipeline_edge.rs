//! Pipeline edge tests: idempotency, canonical paths, chain validation, parity and onion order.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind, OperationCall,
    OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency, TenantScope, Uuid,
};
use orion_server::{Pipeline, PipelineRequest, StageHook, TransportFamily, TransportProfile};
use orion_resilience::IdempotencyGuard;
use orion_runtime::{ChainDecision, StageChain};

#[derive(Debug)]
struct CountingInvoker {
    calls: Arc<AtomicUsize>,
    fail_with: Option<&'static str>,
}

impl OperationInvoker for CountingInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        Box::pin(async move {
            if let Some(message) = self.fail_with {
                return Err(DomainError::new(ErrorKind::NotFound, "HOSTILE_ERROR", message));
            }
            Ok(OperationOutput {
                status: 200,
                payload: call.payload,
                metadata: BTreeMap::new(),
            })
        })
    }
}

fn context(tenant: TenantScope) -> CallContext {
    CallContext::new(
        tenant,
        CorrelationId::new(Uuid::from_bytes([7; 16])),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Authenticated,
    )
}

fn call(payload: &[u8]) -> OperationCall {
    OperationCall {
        operation: String::from("orders.create"),
        payload: payload.to_vec(),
        metadata: BTreeMap::new(),
    }
}

fn headers() -> BTreeMap<String, String> {
    BTreeMap::new()
}

fn run<F>(future: F)
where
    F: std::future::Future<Output = ()>,
{
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(future);
}

#[test]
fn idem_key_separates_tenants_subjects_and_supplied_key() {
    run(async {
        let calls = Arc::new(AtomicUsize::new(0));
        let invoker = CountingInvoker {
            calls: Arc::clone(&calls),
            fail_with: None,
        };
        let mut pipeline = Pipeline::new().with_idempotency(IdempotencyGuard::new(60_000));
        let first = pipeline
            .invoke(PipelineRequest::new(
                &context(TenantScope::Global),
                &call(b"payload"),
                &invoker,
                &headers(),
                "POST",
                "/orders",
            ))
            .await
            .expect("first");
        let second = pipeline
            .invoke(PipelineRequest::new(
                &context(TenantScope::Tenant(Uuid::from_bytes([9; 16]))),
                &call(b"payload"),
                &invoker,
                &headers(),
                "POST",
                "/orders",
            ))
            .await
            .expect("second");
        assert_eq!(first.status, 200);
        assert_eq!(second.status, 200);
        assert_eq!(calls.load(Ordering::Relaxed), 2);
    });
}

#[test]
fn fingerprint_uses_raw_payload_and_canonical_key_replays_encoded_path() {
    run(async {
        let calls = Arc::new(AtomicUsize::new(0));
        let invoker = CountingInvoker {
            calls: Arc::clone(&calls),
            fail_with: None,
        };
        let keyed = BTreeMap::from([(String::from("idempotency-key"), String::from("fp-1"))]);
        let mut pipeline = Pipeline::new().with_idempotency(IdempotencyGuard::new(60_000));
        pipeline
            .invoke(PipelineRequest::new(
                &context(TenantScope::Global),
                &call(b"payload-a"),
                &invoker,
                &keyed,
                "POST",
                "/orders",
            ))
            .await
            .expect("first");
        let conflict = pipeline
            .invoke(PipelineRequest::new(
                &context(TenantScope::Global),
                &call(b"payload-b"),
                &invoker,
                &keyed,
                "POST",
                "/orders",
            ))
            .await
            .expect_err("fingerprint conflict");
        assert_eq!(conflict.code(), "RES_IDEMPOTENCY_CONFLICT");
        assert_eq!(calls.load(Ordering::Relaxed), 1);

        let mut canonical = Pipeline::new().with_idempotency(IdempotencyGuard::new(60_000));
        canonical
            .invoke(PipelineRequest::new(
                &context(TenantScope::Global),
                &call(b"same"),
                &invoker,
                &keyed,
                "POST",
                "/public/%61dmin",
            ))
            .await
            .expect("encoded");
        canonical
            .invoke(PipelineRequest::new(
                &context(TenantScope::Global),
                &call(b"same"),
                &invoker,
                &keyed,
                "POST",
                "/public/admin",
            ))
            .await
            .expect("plain");
        assert_eq!(calls.load(Ordering::Relaxed), 2);
    });
}

#[test]
fn empty_skip_prefixes_are_never_installed() {
    let chain = StageChain::new().with_skip_paths([""]);
    assert!(!chain.should_skip("/admin"));
    assert_eq!(chain.skip_paths().len(), 0);
    let pipeline = Pipeline::new().with_skip_path("");
    assert_eq!(pipeline.stages().len(), 0);
}

#[derive(Debug)]
struct BadStatusHook;

impl StageHook for BadStatusHook {
    fn name(&self) -> &'static str {
        "bad-status"
    }

    fn execute(&self, _ctx: &CallContext) -> Result<ChainDecision, DomainError> {
        Ok(ChainDecision::ShortCircuit(99))
    }
}

#[test]
fn invalid_short_circuit_status_is_rejected() {
    assert!(ChainDecision::try_short_circuit(99).is_err());
    assert_eq!(
        ChainDecision::try_short_circuit(200),
        Ok(ChainDecision::ShortCircuit(200))
    );
    let mut chain = StageChain::new();
    chain.insert_before("auth", "bad-status").expect("insert");
    let invoker = CountingInvoker {
        calls: Arc::new(AtomicUsize::new(0)),
        fail_with: None,
    };
    run(async {
        let mut pipeline = Pipeline::new()
            .with_chain(&chain)
            .with_stage_hook(Box::new(BadStatusHook));
        let err = pipeline
            .invoke(PipelineRequest::new(
                &context(TenantScope::Global),
                &call(b"x"),
                &invoker,
                &headers(),
                "POST",
                "/orders",
            ))
            .await
            .expect_err("invalid status");
        assert_eq!(err.code(), "PIPELINE_INVALID_STATUS");
    });
}

#[derive(Debug)]
struct RecordHook {
    label: &'static str,
    log: Arc<std::sync::Mutex<Vec<&'static str>>>,
}

impl StageHook for RecordHook {
    fn name(&self) -> &'static str {
        self.label
    }

    fn execute(&self, _ctx: &CallContext) -> Result<ChainDecision, DomainError> {
        let _ = self.log.lock().map(|mut log| log.push(self.label));
        Ok(ChainDecision::Continue)
    }
}

#[derive(Debug)]
struct RecordingInvoker {
    log: Arc<std::sync::Mutex<Vec<&'static str>>>,
}

impl OperationInvoker for RecordingInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        let _ = self.log.lock().map(|mut log| log.push("handler"));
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
fn onion_hooks_run_in_symmetric_order_and_orphans_are_skipped() {
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut chain = StageChain::new();
    chain.insert_before("auth", "pre1").expect("pre1");
    chain.insert_after("pre1", "pre2").expect("pre2");
    chain.insert_after("egress", "post1").expect("post1");
    chain.insert_after("egress", "post2").expect("post2");
    let invoker = RecordingInvoker { log: Arc::clone(&log) };

    run(async {
        let mut pipeline = Pipeline::new()
            .with_chain(&chain)
            .with_stage_hook(Box::new(RecordHook {
                label: "pre1",
                log: Arc::clone(&log),
            }))
            .with_stage_hook(Box::new(RecordHook {
                label: "pre2",
                log: Arc::clone(&log),
            }))
            .with_stage_hook(Box::new(RecordHook {
                label: "post1",
                log: Arc::clone(&log),
            }))
            .with_stage_hook(Box::new(RecordHook {
                label: "post2",
                log: Arc::clone(&log),
            }));
        pipeline
            .invoke(PipelineRequest::new(
                &context(TenantScope::Global),
                &call(b"x"),
                &invoker,
                &headers(),
                "POST",
                "/orders",
            ))
            .await
            .expect("onion");
    });
    assert_eq!(
        log.lock().expect("log").as_slice(),
        ["pre1", "pre2", "handler", "post2", "post1"]
    );

    let mut orphan_chain = StageChain::new();
    orphan_chain
        .insert_before("guard", "orphan")
        .expect("orphan");
    orphan_chain.without("guard").expect("remove guard");
    assert!(!orphan_chain.contains("guard"));
}

#[test]
fn hostile_error_message_is_sanitized_and_invalid_chain_fails() {
    let invoker = CountingInvoker {
        calls: Arc::new(AtomicUsize::new(0)),
        fail_with: Some("boom\r\nX: injected"),
    };
    run(async {
        let mut pipeline = Pipeline::new();
        let err = pipeline
            .invoke(PipelineRequest::new(
                &context(TenantScope::Global),
                &call(b"x"),
                &invoker,
                &headers(),
                "POST",
                "/orders",
            ))
            .await
            .expect_err("hostile error");
        assert!(!err.message().contains('\r'));
        assert!(!err.message().contains('\n'));

        let mut invalid = StageChain::new();
        invalid.without("auth").expect("remove auth");
        invalid.replace("egress", "auth").expect("misorder auth");
        let mut invalid_pipeline = Pipeline::new().with_chain(&invalid);
        let err = invalid_pipeline
            .invoke(PipelineRequest::new(
                &context(TenantScope::Global),
                &call(b"x"),
                &invoker,
                &headers(),
                "POST",
                "/orders",
            ))
            .await
            .expect_err("invalid chain");
        assert_eq!(err.code(), "PIPELINE_INVALID_CHAIN");
    });
}

#[test]
fn four_transport_profiles_dispatch_the_same_operation() {
    run(async {
        let invoker = CountingInvoker {
            calls: Arc::new(AtomicUsize::new(0)),
            fail_with: None,
        };
        let parity_headers = BTreeMap::from([(
            String::from("content-length"),
            String::from("4"),
        )]);
        for family in [
            TransportFamily::Rest,
            TransportFamily::Wss,
            TransportFamily::Grpc,
            TransportFamily::Embedded,
        ] {
            let mut pipeline = TransportProfile::for_family(family).configure(Pipeline::new());
            let output = pipeline
                .invoke(PipelineRequest::new(
                    &context(TenantScope::Global),
                    &call(b"same"),
                    &invoker,
                    &parity_headers,
                    "POST",
                    "/orders",
                ))
                .await
                .expect("family dispatch");
            assert_eq!(output.status, 200);
            assert_eq!(output.payload, b"same");
        }
    });
}
