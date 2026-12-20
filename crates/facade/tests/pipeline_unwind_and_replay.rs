//! Regression tests for lifecycle hook isolation, panic unwind safety,
//! RAII idempotency lease release, and status/header-preserving replays.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind,
    OperationCall, OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency, TenantScope,
    Uuid,
};
use orion_facade::interceptor::{InvocationInterceptor, ErrorRecoverer, InterceptDecision};
use orion_contracts::LogSink;
use orion_facade::{
    AppBuilder, AuthHook, RouteGuard, PanicReporting, Pipeline, PipelineRequest, RouterAuthHook, StartMode, UniformQuota,
};
use orion_resilience::IdempotencyGuard;
use orion_runtime::{HookRegistry, LifecycleEvent};

fn run<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(future)
}

fn test_context() -> CallContext {
    CallContext::new(
        TenantScope::Global,
        CorrelationId::new(Uuid::from_bytes([1; 16])),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Public,
    )
}

struct PanicThenCreateInvoker {
    attempts: AtomicUsize,
}

impl OperationInvoker for PanicThenCreateInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        let attempt = self.attempts.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            assert!(attempt != 0, "simulated handler panic");
            Ok(OperationOutput {
                status: 201,
                payload: br#"{"created":true}"#.to_vec(),
                metadata: BTreeMap::from([
                    (String::from("location"), String::from("/orders/77")),
                    (String::from("etag"), String::from("\"etag-77\"")),
                ]),
            })
        })
    }
}

struct PendingWaitInvoker {
    started: Arc<AtomicBool>,
}

impl OperationInvoker for PendingWaitInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        self.started.store(true, Ordering::SeqCst);
        Box::pin(std::future::pending())
    }
}

struct PanicAfterInterceptor;

impl InvocationInterceptor for PanicAfterInterceptor {
    fn before<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: &'a OperationCall,
        _headers: &'a BTreeMap<String, String>,
    ) -> BoxFuture<'a, Result<InterceptDecision, DomainError>> {
        Box::pin(async { Ok(InterceptDecision::Continue) })
    }

    fn after<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: &'a OperationCall,
        _headers: &'a BTreeMap<String, String>,
        _outcome: &'a mut Result<OperationOutput, DomainError>,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async { panic!("simulated after interceptor panic") })
    }
}

struct PanicFilter;

impl ErrorRecoverer for PanicFilter {
    fn try_recover<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _error: &'a DomainError,
    ) -> BoxFuture<'a, Option<OperationOutput>> {
        Box::pin(async { panic!("simulated filter panic") })
    }
}

struct OkInvoker;

impl OperationInvoker for OkInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async {
            Ok(OperationOutput {
                status: 200,
                payload: b"ok".to_vec(),
                metadata: BTreeMap::new(),
            })
        })
    }
}

struct FailingInvoker;

impl OperationInvoker for FailingInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async {
            Err(DomainError::new(
                ErrorKind::InvalidInput,
                "BAD_PAYLOAD",
                "bad",
            ))
        })
    }
}

#[test]
fn startup_hook_panic_does_not_abort_app_run() {
    run(async {
        let surviving = Arc::new(AtomicBool::new(false));
        let surviving_flag = Arc::clone(&surviving);
        let mut hooks = HookRegistry::new();
        hooks.subscribe("panicking", LifecycleEvent::ModuleConfigured, |_| {
            panic!("boom in startup hook");
        });
        hooks.subscribe("survivor", LifecycleEvent::ApplicationBooted, move |_| {
            surviving_flag.store(true, Ordering::SeqCst);
        });
        let token = CancellationToken::new();
        let canceller = token.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            canceller.cancel();
        });
        let app = AppBuilder::new()
            .with_mode(StartMode::WorkOnly)
            .with_invoker(Arc::new(OkInvoker))
            .with_hooks(Arc::new(hooks))
            .with_cancellation(token)
            .build()
            .expect("build app");
        app.run().await.expect("isolated startup hooks must survive panic");
        assert!(surviving.load(Ordering::SeqCst));
    });
}

#[test]
fn panic_in_handler_releases_lease_and_quota_and_replay_preserves_201_headers() {
    run(async {
        let mut pipeline = Pipeline::new()
            .with_idempotency(IdempotencyGuard::new(60_000))
            .with_uniform_quota(UniformQuota::new(4_096, 65_536, 4_096));
        let invoker = PanicThenCreateInvoker {
            attempts: AtomicUsize::new(0),
        };
        let ctx = test_context();
        let headers = BTreeMap::from([(String::from("idempotency-key"), String::from("idem-1"))]);
        let call = OperationCall {
            operation: String::from("orders.create"),
            payload: br#"{"sku":"a"}"#.to_vec(),
            metadata: BTreeMap::new(),
        };

        let first = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &invoker, &headers, "POST", "/orders"))
            .await;
        let err = first.expect_err("panicking handler returns 500 error");
        assert_eq!(err.kind().http_status(), 500);
        assert_eq!(err.code(), "PIPELINE_PANIC");
        assert_eq!(
            pipeline.uniform_quota().expect("quota").in_use(),
            0,
            "uniform ingress quota must release after panic"
        );

        let second = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &invoker, &headers, "POST", "/orders"))
            .await
            .expect("lease must have released after panic");
        assert_eq!(second.status, 201);
        assert_eq!(second.metadata.get("location").map(String::as_str), Some("/orders/77"));

        let third = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &invoker, &headers, "POST", "/orders"))
            .await
            .expect("idempotent replay must succeed");
        assert_eq!(invoker.attempts.load(Ordering::SeqCst), 2, "replay must not re-run handler");
        assert_eq!(third.status, 201);
        assert_eq!(third.metadata.get("location").map(String::as_str), Some("/orders/77"));
        assert_eq!(third.metadata.get("etag").map(String::as_str), Some("\"etag-77\""));
    });
}

#[test]
fn interceptor_after_and_error_recoverer_panics_convert_to_500_without_unwinding() {
    run(async {
        let mut p_after = Pipeline::new().with_interceptor(Arc::new(PanicAfterInterceptor));
        let ctx = test_context();
        let headers = BTreeMap::new();
        let call = OperationCall {
            operation: String::from("orders.list"),
            payload: Vec::new(),
            metadata: BTreeMap::new(),
        };
        let err = p_after
            .invoke(PipelineRequest::new(&ctx, &call, &OkInvoker, &headers, "GET", "/orders"))
            .await
            .expect_err("after panic returns 500");
        assert_eq!(err.kind().http_status(), 500);
        assert_eq!(err.code(), "PIPELINE_PANIC");

        let mut p_filter = Pipeline::new().with_error_recoverer(Arc::new(PanicFilter));
        let err = p_filter
            .invoke(PipelineRequest::new(&ctx, &call, &FailingInvoker, &headers, "GET", "/orders"))
            .await
            .expect_err("filter panic returns 500");
        assert_eq!(err.kind().http_status(), 500);
        assert_eq!(err.code(), "PIPELINE_PANIC");
    });
}

#[test]
fn cancelling_suspended_invocation_releases_idempotency_lease_via_drop() {
    run(async {
        let mut pipeline = Pipeline::new().with_idempotency(IdempotencyGuard::new(60_000));
        let ctx = test_context();
        let headers = BTreeMap::from([(String::from("idempotency-key"), String::from("idem-cancel"))]);
        let call = OperationCall {
            operation: String::from("orders.create"),
            payload: br#"{"sku":"b"}"#.to_vec(),
            metadata: BTreeMap::new(),
        };
        let started = Arc::new(AtomicBool::new(false));
        let pending = PendingWaitInvoker {
            started: Arc::clone(&started),
        };
        tokio::select! {
            _ = pipeline.invoke(PipelineRequest::new(&ctx, &call, &pending, &headers, "POST", "/orders")) => {
                unreachable!("pending invoker never completes");
            }
            () = async {
                while !started.load(Ordering::SeqCst) {
                    tokio::task::yield_now().await;
                }
            } => {}
        }
        let ok = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &OkInvoker, &headers, "POST", "/orders"))
            .await
            .expect("lease dropped with cancelled future so retry must not get IdempotencyInFlight");
        assert_eq!(ok.status, 200);
    });
}

#[derive(Debug)]
struct PanicAuthHook;

impl AuthHook for PanicAuthHook {
    #[expect(clippy::panic_in_result_fn, reason = "test double must panic to prove the boundary")]
    fn authenticate(
        &self,
        _headers: &BTreeMap<String, String>,
    ) -> Result<Option<String>, DomainError> {
        panic!("auth-hook-marker-secret")
    }
}

#[derive(Debug)]
struct PanicGuard;

impl RouteGuard for PanicGuard {
    #[expect(clippy::panic_in_result_fn, reason = "test double must panic to prove the boundary")]
    fn authorize(&self, _subject: Option<&str>, _permission: &str) -> Result<(), DomainError> {
        panic!("guard-hook-marker-secret")
    }
}

#[derive(Debug)]
struct CollectingSink {
    lines: Arc<Mutex<Vec<String>>>,
}

impl LogSink for CollectingSink {
    fn emit(&self, line: &str) {
        self.lines.lock().expect("lines lock").push(String::from(line));
    }
}

#[test]
fn sync_auth_and_guard_hook_panics_convert_to_500_without_payload() {
    run(async {
        let ctx = test_context();
        let headers = BTreeMap::new();
        let call = OperationCall {
            operation: String::from("orders.list"),
            payload: Vec::new(),
            metadata: BTreeMap::new(),
        };
        let mut p_auth = Pipeline::new().with_auth(Box::new(PanicAuthHook));
        let err = p_auth
            .invoke(PipelineRequest::new(&ctx, &call, &OkInvoker, &headers, "GET", "/orders"))
            .await
            .expect_err("auth hook panic returns 500 instead of unwinding");
        assert_eq!(err.code(), "PIPELINE_PANIC");
        assert!(!err.message().contains("auth-hook-marker-secret"), "payload must not leak: {}", err.message());

        let mut p_guard = Pipeline::new().with_guard(Box::new(PanicGuard));
        let err = p_guard
            .invoke(PipelineRequest::new(&ctx, &call, &OkInvoker, &headers, "GET", "/orders"))
            .await
            .expect_err("guard hook panic returns 500 instead of unwinding");
        assert_eq!(err.code(), "PIPELINE_PANIC");
        assert!(!err.message().contains("guard-hook-marker-secret"), "payload must not leak: {}", err.message());
    });
}

#[test]
fn panic_reporting_emits_label_without_payload() {
    run(async {
        let lines = Arc::new(Mutex::new(Vec::new()));
        let sink: Arc<dyn LogSink> = Arc::new(CollectingSink {
            lines: Arc::clone(&lines),
        });
        let mut pipeline = Pipeline::new().with_panic_reporting(PanicReporting::LogToSink(sink));
        let invoker = PanicThenCreateInvoker {
            attempts: AtomicUsize::new(0),
        };
        let ctx = test_context();
        let headers = BTreeMap::new();
        let call = OperationCall {
            operation: String::from("orders.create"),
            payload: Vec::new(),
            metadata: BTreeMap::new(),
        };
        let err = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &invoker, &headers, "POST", "/orders"))
            .await
            .expect_err("handler panic returns 500");
        assert_eq!(err.code(), "PIPELINE_PANIC");
        let recorded = lines.lock().expect("lines lock").clone();
        assert_eq!(recorded.len(), 1, "one report line: {recorded:?}");
        assert!(recorded[0].contains("site=handler"), "label present: {}", recorded[0]);
        assert!(recorded[0].contains("code=PIPELINE_PANIC"), "code present: {}", recorded[0]);
        assert!(!recorded[0].contains("simulated handler panic"), "payload must not be reported: {}", recorded[0]);
    });
}

#[derive(Debug)]
struct SubjectSpyInvoker {
    seen: Arc<Mutex<Option<String>>>,
}

impl OperationInvoker for SubjectSpyInvoker {
    fn invoke<'a>(
        &'a self,
        ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        let subject = ctx.principal().map(|principal| principal.subject().to_owned());
        *self.seen.lock().expect("seen lock") = subject;
        Box::pin(async {
            Ok(OperationOutput {
                status: 200,
                payload: b"ok".to_vec(),
                metadata: BTreeMap::new(),
            })
        })
    }
}

#[test]
fn lowercase_bearer_scheme_authenticates_through_pipeline_hook() {
    run(async {
        let issuer = orion_auth::TokenIssuer::new("k1", b"challenge-test-secret-0123456789");
        let access = issuer
            .issue(&orion_auth::TokenClaims {
                sub: String::from("user-b"),
                purpose: String::from("access"),
                iat: 0,
                exp: 4_000_000_000,
                ..Default::default()
            })
            .expect("issue access token");
        let hook_router = orion_auth::AuthRouter::new(vec![orion_auth::CredentialSource::Bearer])
            .with_issuer(issuer);
        let seen = Arc::new(Mutex::new(None));
        let invoker = SubjectSpyInvoker {
            seen: Arc::clone(&seen),
        };
        let mut pipeline = Pipeline::new()
            .with_auth(Box::new(RouterAuthHook::new(hook_router)));
        let ctx = test_context();
        let headers = BTreeMap::from([(
            String::from("authorization"),
            format!("bearer {access}"),
        )]);
        let call = OperationCall {
            operation: String::from("orders.list"),
            payload: Vec::new(),
            metadata: BTreeMap::new(),
        };
        let out = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &invoker, &headers, "GET", "/orders"))
            .await
            .expect("lowercase bearer reaches handler");
        assert_eq!(out.status, 200);
        assert_eq!(
            *seen.lock().expect("seen lock"),
            Some(String::from("user-b")),
            "lowercase bearer scheme must authenticate identity, not degrade to anonymous"
        );
    });
}
