#![cfg(feature = "resilience")]
#![allow(missing_docs, reason = "integration test")]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, OperationCall,
    OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency, TenantScope, Uuid,
};
use orion_facade::pipeline::{Pipeline, PipelineRequest};
use orion_facade::{
    AppBuilder, BindAddress, ReloadOutcome, Reloadable, ScopedProviderRegistry, invalid_reload,
};
use orion_runtime::{HookRegistry, LifecycleEvent};

#[derive(Debug)]
struct ScopedProbe;

struct NoopInvoker;
impl OperationInvoker for NoopInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async {
            Ok(OperationOutput {
                status: 200,
                payload: Vec::new(),
                metadata: BTreeMap::new(),
            })
        })
    }
}

fn make_ctx(seed: u8) -> CallContext {
    CallContext::new(
        TenantScope::Global,
        CorrelationId::new(Uuid::from_bytes([seed; 16])),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Authenticated,
    )
}

#[test]
fn reloadable_handles_50_burst_reloads_and_preserves_healthy_state_on_invalid() {
    let reloadable = Reloadable::new(0_u64, 0);
    for step in 1..=50_u64 {
        let outcome = reloadable.apply(|_cur| Ok(step)).expect("apply");
        assert_eq!(outcome, ReloadOutcome::Applied);
    }
    assert_eq!(reloadable.get(), 50);

    let err = reloadable
        .apply(|_cur| Err(invalid_reload()))
        .expect_err("invalid reload must fail");
    assert_eq!(err.code(), "RELOAD_VALIDATION_FAILED");
    assert_eq!(
        reloadable.get(),
        50,
        "previous healthy config must survive invalid candidate"
    );
}

#[tokio::test]
async fn request_scope_registry_concurrent_tasks_and_panics_leak_zero_buckets() {
    struct ConcurrentInvoker {
        registry: Arc<ScopedProviderRegistry>,
        should_panic: bool,
    }

    impl OperationInvoker for ConcurrentInvoker {
        fn invoke<'a>(
            &'a self,
            ctx: &'a CallContext,
            _call: OperationCall,
        ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
            let first = self.registry.get::<ScopedProbe>(ctx).expect("first get");
            let second = self.registry.get::<ScopedProbe>(ctx).expect("second get");
            assert!(Arc::ptr_eq(&first, &second));
            assert!(!self.should_panic, "simulated panic inside request task");
            Box::pin(async {
                Ok(OperationOutput {
                    status: 200,
                    payload: Vec::new(),
                    metadata: BTreeMap::new(),
                })
            })
        }
    }

    let registry = Arc::new(ScopedProviderRegistry::new());
    registry
        .register::<ScopedProbe>(|_| Arc::new(ScopedProbe))
        .expect("register");

    let mut handles = Vec::new();
    for idx in 1..=16_u8 {
        let reg = Arc::clone(&registry);
        handles.push(tokio::spawn(async move {
            let ctx = make_ctx(idx);
            let call = OperationCall {
                operation: String::from("GET /scope"),
                payload: Vec::new(),
                metadata: BTreeMap::new(),
            };
            let invoker = ConcurrentInvoker {
                registry: Arc::clone(&reg),
                should_panic: idx >= 9,
            };
            let headers = BTreeMap::new();
            let mut pipeline = Pipeline::new().with_request_scope(reg);
            pipeline
                .invoke(PipelineRequest::new(&ctx, &call, &invoker, &headers, "GET", "/scope"))
                .await
                .is_err()
        }));
    }

    let mut failed = 0usize;
    for handle in handles {
        if handle.await.expect("pipeline catches panic") {
            failed += 1;
        }
    }
    assert_eq!(failed, 8);
    assert_eq!(
        registry.active_scope_count(),
        0,
        "all normal and panicked request scopes must be evicted"
    );
}

#[tokio::test]
async fn lifecycle_hooks_fire_on_listener_ready_and_pre_shutdown_on_cancel() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    drop(listener);

    let ready = Arc::new(AtomicBool::new(false));
    let pre_shutdown = Arc::new(AtomicBool::new(false));
    let ready_flag = Arc::clone(&ready);
    let shutdown_flag = Arc::clone(&pre_shutdown);

    let mut hooks = HookRegistry::new();
    hooks.subscribe("ready-probe", LifecycleEvent::ListenerReady, move |_| {
        ready_flag.store(true, Ordering::Release);
    });
    hooks.subscribe("drain-probe", LifecycleEvent::PreShutdown, move |_| {
        shutdown_flag.store(true, Ordering::Release);
    });

    let cancel = CancellationToken::new();
    let app = AppBuilder::new()
        .with_bind(BindAddress::Tcp(addr))
        .with_invoker(Arc::new(NoopInvoker))
        .with_hooks(Arc::new(hooks))
        .with_cancellation(cancel.clone())
        .build()
        .expect("build");
    let server = tokio::spawn(async move { app.run().await });

    for _ in 0..80 {
        if ready.load(Ordering::Acquire) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(ready.load(Ordering::Acquire), "ListenerReady must fire after bind");

    cancel.cancel();
    let _ = server.await;
    assert!(
        pre_shutdown.load(Ordering::Acquire),
        "PreShutdown must fire on cancellation"
    );
}
