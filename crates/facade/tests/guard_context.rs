//! Guard context propagation and typed denial identity (stage 4).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind,
    OperationCall, OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency,
    TenantScope, Uuid,
};
use orion_facade::route_policies::{RoutePolicy, RouteTable};
use orion_facade::{RouteGuard, Pipeline, PipelineRequest};
use orion_runtime::{HookRegistry, LifecycleHook};

#[derive(Debug)]
struct EchoInvoker;

impl OperationInvoker for EchoInvoker {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SeenContext {
    whole_ctx_used: bool,
    tenant_is_global: bool,
    corr_first_byte: u8,
}

#[derive(Debug)]
struct ContextGuard {
    seen: Arc<Mutex<Vec<SeenContext>>>,
    deny: bool,
}

impl RouteGuard for ContextGuard {
    fn authorize(
        &self,
        _subject: Option<&str>,
        _permission: &str,
    ) -> Result<(), DomainError> {
        // Reaching here means the context path was bypassed.
        self.seen.lock().map_err(|_poison| DomainError::new(ErrorKind::Internal, "GUARD_TEST_LOCK", "seen lock poisoned"))?.push(SeenContext {
            whole_ctx_used: false,
            tenant_is_global: false,
            corr_first_byte: 0,
        });
        Ok(())
    }

    fn authorize_ctx(
        &self,
        ctx: &CallContext,
        _subject: Option<&str>,
        _permission: &str,
    ) -> Result<(), DomainError> {
        self.seen.lock().map_err(|_poison| DomainError::new(ErrorKind::Internal, "GUARD_TEST_LOCK", "seen lock poisoned"))?.push(SeenContext {
            whole_ctx_used: true,
            tenant_is_global: ctx.tenant() == TenantScope::Global,
            corr_first_byte: ctx.correlation_id().get().as_bytes()[0],
        });
        if self.deny {
            Err(DomainError::new(ErrorKind::Forbidden, "CTX_DENY", "context guard denied"))
        } else {
            Ok(())
        }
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

fn run<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(future)
}

#[test]
fn named_guard_receives_call_context_and_denial_hook_carries_its_name() {
    run(async {
        let seen_guard = Arc::new(Mutex::new(Vec::new()));
        let guard = ContextGuard { seen: Arc::clone(&seen_guard), deny: true };
        let fired: Arc<Mutex<Vec<LifecycleHook>>> = Arc::new(Mutex::new(Vec::new()));
        let fired_capture = Arc::clone(&fired);
        let mut registry = HookRegistry::new();
        registry.subscribe("denied", LifecycleHook::OnGuardDenied { guard: String::new() }, move |hook| {
            fired_capture.lock().expect("fired lock").push(hook);
        });
        let hooks = Arc::new(registry);

        let table = RouteTable::new()
            .group("admin", RoutePolicy::new().with_guards(&["ctxguard"]))
            .route("/orders", "admin");
        let mut pipeline = Pipeline::new()
            .with_route_table(table)
            .with_named_guard("ctxguard", Arc::new(guard))
            .with_lifecycle_hooks(Arc::clone(&hooks));

        let ctx = context();
        let call = OperationCall {
            operation: String::from("orders.create"),
            payload: b"{}".to_vec(),
            metadata: BTreeMap::new(),
        };
        let empty = BTreeMap::new();
        let err = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &EchoInvoker, &empty, "POST", "/orders"))
            .await
            .expect_err("context guard denies");
        assert_eq!(err.code(), "CTX_DENY");

        let seen = seen_guard.lock().expect("seen lock");
        assert_eq!(seen.len(), 1, "guard consulted exactly once");
        assert!(seen[0].whole_ctx_used, "authorize_ctx path used, not plain authorize");
        assert!(seen[0].tenant_is_global, "tenant carried by the context");
        assert_eq!(seen[0].corr_first_byte, 7, "correlation carried by the context");

        let fired = fired.lock().expect("fired lock");
        assert_eq!(fired.len(), 1, "exactly one denial hook fired");
        assert!(
            matches!(&fired[0], LifecycleHook::OnGuardDenied { guard } if guard == "ctxguard"),
            "denial hook carries the denying guard name: {:?}",
            fired[0]
        );
    });
}

#[test]
fn global_guard_denial_hook_carries_global_identity() {
    run(async {
        let seen_guard = Arc::new(Mutex::new(Vec::new()));
        let guard = ContextGuard { seen: Arc::clone(&seen_guard), deny: true };
        let fired: Arc<Mutex<Vec<LifecycleHook>>> = Arc::new(Mutex::new(Vec::new()));
        let fired_capture = Arc::clone(&fired);
        let mut registry = HookRegistry::new();
        registry.subscribe("denied", LifecycleHook::OnGuardDenied { guard: String::new() }, move |hook| {
            fired_capture.lock().expect("fired lock").push(hook);
        });
        let hooks = Arc::new(registry);

        let mut pipeline = Pipeline::new()
            .with_guard(Box::new(guard))
            .with_lifecycle_hooks(Arc::clone(&hooks));
        let ctx = context();
        let call = OperationCall {
            operation: String::from("orders.create"),
            payload: b"{}".to_vec(),
            metadata: BTreeMap::new(),
        };
        let empty = BTreeMap::new();
        let err = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &EchoInvoker, &empty, "POST", "/orders"))
            .await
            .expect_err("global guard denies");
        assert_eq!(err.code(), "CTX_DENY");

        let fired = fired.lock().expect("fired lock");
        assert_eq!(fired.len(), 1);
        assert!(
            matches!(&fired[0], LifecycleHook::OnGuardDenied { guard } if guard == "<global>"),
            "global denial identity: {:?}",
            fired[0]
        );
    });
}
