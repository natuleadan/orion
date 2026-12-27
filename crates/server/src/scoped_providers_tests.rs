use std::sync::{Arc, Barrier};
use std::sync::atomic::{AtomicU64, Ordering};

use orion_contracts::{
    CancellationToken, CorrelationId, ErrorKind, ProjectionRole, ReadConsistency, TenantScope, Uuid,
};

use super::{DurableScopeId, ScopedProviderRegistry};

#[derive(Debug)]
struct Counter {
    seq: u64,
}

#[derive(Debug)]
struct Unregistered;

fn context(byte: u8) -> orion_contracts::CallContext {
    orion_contracts::CallContext::new(
        TenantScope::Global,
        CorrelationId::new(Uuid::from_bytes([byte; 16])),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Authenticated,
    )
}

fn registry_with_counter() -> (ScopedProviderRegistry, Arc<AtomicU64>) {
    let creations = Arc::new(AtomicU64::new(0));
    let counter = Arc::clone(&creations);
    let registry = ScopedProviderRegistry::new();
    registry
        .register::<Counter>(move |_ctx| {
            let seq = counter.fetch_add(1, Ordering::Relaxed);
            Arc::new(Counter { seq })
        })
        .expect("factory registers");
    (registry, creations)
}

#[test]
fn same_correlation_reuses_one_instance_until_leave() {
    let (registry, creations) = registry_with_counter();
    let ctx = context(3);
    let first = registry.get::<Counter>(&ctx).expect("scoped instance");
    let second = registry.get::<Counter>(&ctx).expect("scoped instance again");
    assert!(Arc::ptr_eq(&first, &second), "same correlation shares one instance");
    assert_eq!(creations.load(Ordering::Relaxed), 1, "factory ran once per correlation");

    registry.leave_entry(ctx.correlation_id(), ctx.cancellation());
    let third = registry.get::<Counter>(&ctx).expect("instance after leave");
    assert!(!Arc::ptr_eq(&first, &third), "leave evicts the cached instance");
    assert_eq!(third.seq, 1, "factory ran again after eviction");
}

#[test]
fn different_correlations_get_different_instances() {
    let (registry, creations) = registry_with_counter();
    let first = registry.get::<Counter>(&context(1)).expect("first correlation");
    let second = registry.get::<Counter>(&context(2)).expect("second correlation");
    assert!(!Arc::ptr_eq(&first, &second), "distinct correlations are isolated");
    assert_eq!(creations.load(Ordering::Relaxed), 2, "one creation per correlation");
    assert_eq!(registry.active_scope_count(), 2, "two buckets cached");
}

#[test]
fn same_correlation_with_distinct_tokens_stays_isolated() {
    let (registry, creations) = registry_with_counter();
    let first = registry.get::<Counter>(&context(4)).expect("first call");
    let second = registry.get::<Counter>(&context(4)).expect("second call");
    assert!(
        !Arc::ptr_eq(&first, &second),
        "identical correlation with a fresh token is a distinct invocation"
    );
    assert_eq!(creations.load(Ordering::Relaxed), 2, "one creation per token identity");
}

#[test]
fn duplicate_registration_and_unregistered_types_are_explicit() {
    let (registry, _creations) = registry_with_counter();
    let error = registry
        .register::<Counter>(|_ctx| Arc::new(Counter { seq: 99 }))
        .expect_err("duplicate registration rejected");
    assert_eq!(error.kind(), ErrorKind::Conflict, "duplicate is a conflict");
    assert_eq!(error.code(), "REQUEST_SCOPE_DUPLICATE", "duplicate code is stable");

    assert!(registry.get::<Unregistered>(&context(5)).is_none(), "unregistered type is absent");
}

#[test]
fn concurrent_get_constructs_single_instance_per_call() {
    let (registry, creations) = registry_with_counter();
    let registry = Arc::new(registry);
    let ctx = Arc::new(context(11));
    let _guard = registry.scope_guard(&ctx);
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let reg = Arc::clone(&registry);
        let call_ctx = Arc::clone(&ctx);
        let gate = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            gate.wait();
            reg.get::<Counter>(&call_ctx).expect("scoped instance")
        }));
    }
    let results: Vec<Arc<Counter>> = handles.into_iter().map(|h| h.join().expect("thread ok")).collect();
    assert_eq!(creations.load(Ordering::Acquire), 1, "factory runs exactly once under contention");
    for item in &results[1..] {
        assert!(Arc::ptr_eq(&results[0], item), "all threads share one Arc");
    }
}

#[test]
fn durable_scope_enforces_capacity_eviction_and_single_construction() {
    let creations = Arc::new(AtomicU64::new(0));
    let counter = Arc::clone(&creations);
    let vitals = Arc::new(crate::admission::ProviderVitals::new());
    let registry = Arc::new(
        ScopedProviderRegistry::new_with_capacity(2).with_vitals(Arc::clone(&vitals)),
    );
    registry
        .register::<Counter>(move |_ctx| {
            let seq = counter.fetch_add(1, Ordering::Relaxed);
            Arc::new(Counter { seq })
        })
        .expect("register");

    let g1 = DurableScopeId::new("tenant-a").expect("g1");
    let g2 = DurableScopeId::new("tenant-b").expect("g2");
    let g3 = DurableScopeId::new("tenant-c").expect("g3");
    let ctx = Arc::new(context(12));

    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for _ in 0..4 {
        let reg = Arc::clone(&registry);
        let group = g1.clone();
        let call_ctx = Arc::clone(&ctx);
        let gate = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            gate.wait();
            reg.get_durable::<Counter>(&group, &call_ctx)
                .expect("durable ok")
                .expect("present")
        }));
    }
    let items: Vec<Arc<Counter>> = handles.into_iter().map(|h| h.join().expect("thread ok")).collect();
    assert_eq!(creations.load(Ordering::Acquire), 1, "durable group constructed once");
    assert!(items.iter().all(|item| Arc::ptr_eq(&items[0], item)));

    let _b = registry.get_durable::<Counter>(&g2, &ctx).expect("g2 ok").expect("present");
    assert_eq!(registry.durable_scope_count(), 2);
    let err = registry.get_durable::<Counter>(&g3, &ctx).expect_err("capacity enforced");
    assert_eq!(err.kind(), ErrorKind::Unavailable);
    assert_eq!(err.code(), "DURABLE_SCOPE_CAPACITY");

    assert!(registry.evict_durable(&g1), "evict existing group");
    assert_eq!(registry.durable_scope_count(), 1);
    let _c = registry.get_durable::<Counter>(&g3, &ctx).expect("g3 succeeds after eviction");
    assert_eq!(vitals.successful_builds(), 3, "vitals updated on each construction");
}

#[test]
fn transient_and_replace_behave_explicitly() {
    let registry = ScopedProviderRegistry::new();
    let seq = Arc::new(AtomicU64::new(0));
    let seq_clone = Arc::clone(&seq);
    registry
        .register_transient::<Counter>(move |_ctx| {
            Arc::new(Counter { seq: seq_clone.fetch_add(1, Ordering::Relaxed) })
        })
        .expect("transient registers");
    let ctx = context(13);
    let a = registry.get::<Counter>(&ctx).expect("first transient");
    let b = registry.get::<Counter>(&ctx).expect("second transient");
    assert!(!Arc::ptr_eq(&a, &b), "transient builds fresh each time");
    assert_eq!((a.seq, b.seq), (0, 1));

    registry.replace::<Counter>(|_ctx| Arc::new(Counter { seq: 42 })).expect("replace succeeds");
    let c = registry.get::<Counter>(&ctx).expect("replaced transient");
    assert_eq!(c.seq, 42);

    // Transient provider is never cached in durable scopes either.
    let g = DurableScopeId::new("durable-transient").expect("group");
    let d1 = registry.get_durable::<Counter>(&g, &ctx).expect("d1").expect("some");
    let d2 = registry.get_durable::<Counter>(&g, &ctx).expect("d2").expect("some");
    assert!(!Arc::ptr_eq(&d1, &d2), "transient is not cached in durable scope");

    // Replacing a scoped factory invalidates cached durable instances.
    let scoped_reg = ScopedProviderRegistry::new();
    scoped_reg.register::<Counter>(|_ctx| Arc::new(Counter { seq: 1 })).expect("reg");
    assert_eq!(scoped_reg.get_durable::<Counter>(&g, &ctx).expect("ok").expect("some").seq, 1);
    scoped_reg.replace::<Counter>(|_ctx| Arc::new(Counter { seq: 2 })).expect("replace");
    assert_eq!(
        scoped_reg.get_durable::<Counter>(&g, &ctx).expect("ok").expect("some").seq,
        2,
        "replace invalidates durable cache"
    );

    let err = registry
        .replace::<Unregistered>(|_ctx| Arc::new(Unregistered))
        .expect_err("replace missing rejected");
    assert_eq!(err.kind(), ErrorKind::NotFound);
}

#[derive(Debug)]
struct ScopeProbe {
    registry: Arc<ScopedProviderRegistry>,
    seen: Arc<std::sync::Mutex<Vec<(bool, u64)>>>,
}

impl orion_contracts::OperationInvoker for ScopeProbe {
    fn invoke<'a>(
        &'a self,
        ctx: &'a orion_contracts::CallContext,
        _call: orion_contracts::OperationCall,
    ) -> orion_contracts::BoxFuture<'a, Result<orion_contracts::OperationOutput, orion_contracts::DomainError>> {
        let first = self.registry.get::<Counter>(ctx).expect("scoped instance");
        let second = self.registry.get::<Counter>(ctx).expect("scoped instance again");
        self.seen
            .lock()
            .expect("seen lock")
            .push((Arc::ptr_eq(&first, &second), first.seq));
        Box::pin(async move {
            Ok(orion_contracts::OperationOutput {
                status: 200,
                payload: Vec::new(),
                metadata: std::collections::BTreeMap::new(),
            })
        })
    }
}

#[tokio::test]
async fn pipeline_evicts_the_scope_between_invocations() {
    use orion_contracts::OperationCall;

    use crate::pipeline::{Pipeline, PipelineRequest};

    let (registry, creations) = registry_with_counter();
    let registry = Arc::new(registry);
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let probe = ScopeProbe { registry: Arc::clone(&registry), seen: Arc::clone(&seen) };
    let mut pipeline = Pipeline::new().with_request_scope(Arc::clone(&registry));
    let ctx = context(9);
    let call = OperationCall {
        operation: String::from("probe.run"),
        payload: Vec::new(),
        metadata: std::collections::BTreeMap::new(),
    };
    let headers = std::collections::BTreeMap::new();

    for _ in 0..2 {
        let request = PipelineRequest::new(&ctx, &call, &probe, &headers, "GET", "/probe");
        pipeline.invoke(request).await.expect("invoke completes");
    }

    assert_eq!(
        *seen.lock().expect("seen lock"),
        vec![(true, 0), (true, 1)],
        "one instance per invocation, evicted between invocations"
    );
    assert_eq!(creations.load(Ordering::Relaxed), 2, "factory ran once per invocation");
    assert_eq!(registry.active_scope_count(), 0, "no bucket leaks after invocations");
}

#[tokio::test]
async fn raw_scope_guard_evicts_on_unwind() {
    let (registry, creations) = registry_with_counter();
    let registry = Arc::new(registry);
    let raw_registry = Arc::clone(&registry);
    let raw_joined = tokio::spawn(async move {
        let ctx = context(10);
        let _guard = raw_registry.scope_guard(&ctx);
        let _instance = raw_registry.get::<Counter>(&ctx).expect("scoped instance");
        panic!("direct task unwind");
    })
    .await;
    assert!(raw_joined.expect_err("raw task panic propagates").is_panic());
    assert_eq!(creations.load(Ordering::Relaxed), 1);
    assert_eq!(registry.active_scope_count(), 0);
}
