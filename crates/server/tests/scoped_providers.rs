//! Integration tests for `ScopedProviderRegistry` unwind eviction, singleton bridging, and type diagnostics.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, OperationCall,
    OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency, TenantScope, Uuid,
};
use orion_server::ScopedProviderRegistry;
use orion_server::pipeline::{Pipeline, PipelineRequest};

#[derive(Debug)]
struct Counter;

#[derive(Debug)]
struct SharedConfig {
    region: &'static str,
}

fn context(byte: u8) -> CallContext {
    CallContext::new(
        TenantScope::Global,
        CorrelationId::new(Uuid::from_bytes([byte; 16])),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Authenticated,
    )
}

#[derive(Debug)]
struct PanicInvoker {
    registry: Arc<ScopedProviderRegistry>,
}

impl OperationInvoker for PanicInvoker {
    fn invoke<'a>(
        &'a self,
        ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        let _instance = self.registry.get::<Counter>(ctx).expect("scoped instance");
        panic!("invoker failed mid-invoke");
    }
}

#[tokio::test]
async fn pipeline_panic_evicts_scope() {
    let creations = Arc::new(AtomicU64::new(0));
    let registry = Arc::new(ScopedProviderRegistry::new());
    let counter_creations = Arc::clone(&creations);
    registry
        .register::<Counter>(move |_ctx| {
            counter_creations.fetch_add(1, Ordering::Relaxed);
            Arc::new(Counter)
        })
        .expect("register counter");

    let task_registry = Arc::clone(&registry);
    let err = tokio::spawn(async move {
        let probe = PanicInvoker { registry: Arc::clone(&task_registry) };
        let mut pipeline = Pipeline::new().with_request_scope(Arc::clone(&task_registry));
        let ctx = context(11);
        let call = OperationCall {
            operation: String::from("probe.panic"),
            payload: Vec::new(),
            metadata: BTreeMap::new(),
        };
        let headers = BTreeMap::new();
        let request = PipelineRequest::new(&ctx, &call, &probe, &headers, "GET", "/probe");
        pipeline.invoke(request).await
    })
    .await
    .expect("pipeline must catch invoker panic instead of unwinding task")
    .expect_err("panicking invoker becomes domain error");
    assert_eq!(err.code(), "PIPELINE_PANIC");
    assert_eq!(creations.load(Ordering::Relaxed), 1);
    assert_eq!(registry.active_scope_count(), 0);
}

#[test]
fn register_shared_bridges_singleton_and_missing_provider_names_type() {
    let registry = ScopedProviderRegistry::new();
    let shared = Arc::new(SharedConfig { region: "eu-west-1" });
    registry.register_shared(Arc::clone(&shared)).expect("register shared");

    let ctx_a = context(1);
    let ctx_b = context(2);
    let resolved_a = registry.get::<SharedConfig>(&ctx_a).expect("resolved a");
    let resolved_b = registry.get::<SharedConfig>(&ctx_b).expect("resolved b");
    assert!(Arc::ptr_eq(&shared, &resolved_a), "same singleton Arc across requests");
    assert!(Arc::ptr_eq(&resolved_a, &resolved_b), "same singleton Arc across requests");
    assert_eq!(resolved_a.region, "eu-west-1");

    let missing = ScopedProviderRegistry::missing_provider_error::<Counter>();
    assert_eq!(missing.code(), "REQUEST_SCOPE_MISSING");
    assert!(missing.message().contains("Counter"), "diagnostic names missing type: {}", missing.message());
}
