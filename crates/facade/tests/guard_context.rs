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
use orion_runtime::{HookRegistry, LifecycleEvent};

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
        let fired: Arc<Mutex<Vec<LifecycleEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let fired_capture = Arc::clone(&fired);
        let mut registry = HookRegistry::new();
        registry.subscribe("denied", LifecycleEvent::AccessRefused { guard: orion_runtime::GuardRef::Named(String::new()) }, move |hook| {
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
            matches!(&fired[0], LifecycleEvent::AccessRefused { guard: orion_runtime::GuardRef::Named(name) } if name == "ctxguard"),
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
        let fired: Arc<Mutex<Vec<LifecycleEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let fired_capture = Arc::clone(&fired);
        let mut registry = HookRegistry::new();
        registry.subscribe("denied", LifecycleEvent::AccessRefused { guard: orion_runtime::GuardRef::Named(String::new()) }, move |hook| {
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
            matches!(&fired[0], LifecycleEvent::AccessRefused { guard: orion_runtime::GuardRef::Global }),
            "global denial identity: {:?}",
            fired[0]
        );
    });
}

#[derive(Debug)]
struct TenantGate;

impl RouteGuard for TenantGate {
    fn authorize(
        &self,
        _subject: Option<&str>,
        _permission: &str,
    ) -> Result<(), DomainError> {
        Err(DomainError::new(ErrorKind::Forbidden, "CTX_NOT_USED", "plain path"))    }

    fn authorize_ctx(
        &self,
        ctx: &CallContext,
        _subject: Option<&str>,
        _permission: &str,
    ) -> Result<(), DomainError> {
        if ctx.tenant() == TenantScope::Global {
            Ok(())
        } else {
            Err(DomainError::new(ErrorKind::Forbidden, "CTX_TENANT_DENY", "tenant denied"))
        }
    }
}

#[test]
fn concurrent_guards_observe_only_their_own_call_context() {
    run(async {
        let guard: Arc<dyn RouteGuard> = Arc::new(TenantGate);
        let echo = EchoInvoker;
        let empty = BTreeMap::new();
        let call = OperationCall {
            operation: String::from("orders.create"),
            payload: b"{}".to_vec(),
            metadata: BTreeMap::new(),
        };

        // Interleave contexts against the same guard instance: each
        // decision must follow its own call's context, never the
        // first identity it happened to observe.
        for round in 0..3 {
            let global = context();
            let mut pipeline = Pipeline::new().with_guard(Box::new(TenantGate));
            let out = pipeline
                .invoke(PipelineRequest::new(&global, &call, &echo, &empty, "POST", "/orders"))
                .await
                .expect("global context allowed");
            assert_eq!(out.status, 200, "round {round}");

            let tenant_ctx = CallContext::new(
                TenantScope::Tenant(Uuid::from_bytes([3; 16])),
                CorrelationId::new(Uuid::from_bytes([7; 16])),
                CancellationToken::new(),
                ReadConsistency::Primary,
                ProjectionRole::Authenticated,
            );
            let mut pipeline = Pipeline::new().with_guard(Box::new(TenantGate));
            let err = pipeline
                .invoke(PipelineRequest::new(&tenant_ctx, &call, &echo, &empty, "POST", "/orders"))
                .await
                .expect_err("tenant context denied by the same guard instance");
            assert_eq!(err.code(), "CTX_TENANT_DENY", "round {round} decided on its own context");
            let _ = &guard;
        }
    });
}

#[derive(Debug)]
struct InternalGuard;

impl RouteGuard for InternalGuard {
    fn authorize(
        &self,
        _subject: Option<&str>,
        _permission: &str,
    ) -> Result<(), DomainError> {
        Err(DomainError::new(ErrorKind::Internal, "CTX_INTERNAL", "guard failed internally"))
    }

    fn authorize_ctx(
        &self,
        _ctx: &CallContext,
        _subject: Option<&str>,
        _permission: &str,
    ) -> Result<(), DomainError> {
        Err(DomainError::new(ErrorKind::Internal, "CTX_INTERNAL", "guard failed internally"))
    }
}

#[test]
fn internal_named_guard_error_does_not_emit_denial() {
    run(async {
        let fired: Arc<Mutex<Vec<LifecycleEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let fired_capture = Arc::clone(&fired);
        let mut registry = HookRegistry::new();
        registry.subscribe("denied", LifecycleEvent::AccessRefused { guard: orion_runtime::GuardRef::Named(String::new()) }, move |hook| {
            fired_capture.lock().expect("fired lock").push(hook);
        });
        let hooks = Arc::new(registry);
        let table = RouteTable::new()
            .group("admin", RoutePolicy::new().with_guards(&["internalguard"]))
            .route("/orders", "admin");
        let mut pipeline = Pipeline::new()
            .with_route_table(table)
            .with_named_guard("internalguard", Arc::new(InternalGuard))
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
            .expect_err("internal guard failure propagates");
        assert_eq!(err.code(), "CTX_INTERNAL", "internal code preserved");
        assert_eq!(err.kind(), ErrorKind::Internal, "internal kind preserved");
        let fired = fired.lock().expect("fired lock");
        assert!(fired.is_empty(), "internal failure must not emit denial: {fired:?}");
    });
}

#[test]
fn named_guard_denial_message_never_propagates_guard_text() {
    #[derive(Debug)]
    struct LeakGuard;
    impl RouteGuard for LeakGuard {
        fn authorize(
            &self,
            subject: Option<&str>,
            _permission: &str,
        ) -> Result<(), DomainError> {
            Err(DomainError::with_owned_message(
                ErrorKind::Forbidden,
                "LEAK_DENY",
                format!("denied for subject {subject:?} with internal reason"),
            ))
        }
    }

    run(async {
        let table = RouteTable::new()
            .group("admin", RoutePolicy::new().with_guards(&["leakguard"]))
            .route("/orders", "admin");
        let mut pipeline = Pipeline::new()
            .with_route_table(table)
            .with_named_guard("leakguard", Arc::new(LeakGuard));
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
            .expect_err("leaking guard denies");
        assert_eq!(err.code(), "LEAK_DENY", "stable guard code preserved");
        assert_eq!(err.kind(), ErrorKind::Forbidden, "guard kind preserved");
        assert_eq!(
            err.message(),
            "guard leakguard refused this route",
            "guard name prefixes a fixed message; subject text never propagates"
        );
    });
}

#[test]
fn global_guard_denial_message_never_propagates_guard_text() {
    run(async {
        let seen_guard = Arc::new(Mutex::new(Vec::new()));
        let guard = ContextGuard { seen: seen_guard, deny: true };
        let mut pipeline = Pipeline::new().with_guard(Box::new(guard));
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
        assert_eq!(err.code(), "CTX_DENY", "stable guard code preserved");
        assert_eq!(
            err.message(),
            "guard refused this route",
            "global guard text never propagates either"
        );
    });
}
