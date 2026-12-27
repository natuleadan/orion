//! Regression tests for path-aware rate key resolution and route-scoped interceptors.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, OperationCall,
    OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency, TenantScope, Uuid,
};
use orion_server::InterceptDecision;
use orion_server::interceptor::InvocationInterceptor;
use orion_server::pipeline::{Pipeline, PipelineRequest};
use orion_server::shared::SharedGuards;
use orion_resilience::RateLimiter;

#[derive(Debug)]
struct OkInvoker;

impl OperationInvoker for OkInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async {
            Ok(OperationOutput { status: 200, payload: b"ok".to_vec(), metadata: BTreeMap::new() })
        })
    }
}

struct CountingInterceptor {
    before_hits: Arc<AtomicU32>,
    after_hits: Arc<AtomicU32>,
}

impl InvocationInterceptor for CountingInterceptor {
    fn before<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: &'a OperationCall,
        _headers: &'a BTreeMap<String, String>,
    ) -> BoxFuture<'a, Result<InterceptDecision, DomainError>> {
        self.before_hits.fetch_add(1, Ordering::Relaxed);
        Box::pin(async { Ok(InterceptDecision::Continue) })
    }

    fn after<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: &'a OperationCall,
        _headers: &'a BTreeMap<String, String>,
        _outcome: &'a mut Result<OperationOutput, DomainError>,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        self.after_hits.fetch_add(1, Ordering::Relaxed);
        Box::pin(async { Ok(()) })
    }
}

fn context() -> CallContext {
    CallContext::new(
        TenantScope::Tenant(Uuid::from_bytes([1; 16])),
        CorrelationId::new(Uuid::from_bytes([5; 16])),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Authenticated,
    )
}

#[tokio::test]
async fn path_aware_rate_key_resolver_isolates_buckets_by_path() {
    let bundle = SharedGuards::new()
        .with_pre_rate_limiter(RateLimiter::new(1, 60_000))
        .with_rate_key_path_resolver(|ctx, _headers, path| {
            let tenant = match ctx.tenant() {
                TenantScope::Tenant(id) => format!("{id}"),
                _ => String::from("global"),
            };
            Some(format!("{tenant}:{path}"))
        });
    let mut pipeline = Pipeline::new().with_shared_bundle(&bundle);
    let ctx = context();
    let headers = BTreeMap::new();
    let call = OperationCall { operation: String::from("op"), payload: Vec::new(), metadata: BTreeMap::new() };

    let ok_orders = pipeline
        .invoke(PipelineRequest::new(&ctx, &call, &OkInvoker, &headers, "GET", "/orders"))
        .await;
    assert_eq!(ok_orders.expect("first /orders").status, 200);

    let ok_reports = pipeline
        .invoke(PipelineRequest::new(&ctx, &call, &OkInvoker, &headers, "GET", "/reports"))
        .await;
    assert_eq!(ok_reports.expect("/reports uses separate bucket").status, 200);

    let limited_orders = pipeline
        .invoke(PipelineRequest::new(&ctx, &call, &OkInvoker, &headers, "GET", "/orders"))
        .await
        .expect("429 rate-limited output");
    assert_eq!(limited_orders.status, 429);
}

#[tokio::test]
async fn route_scoped_interceptor_runs_only_for_matching_prefix() {
    let before_hits = Arc::new(AtomicU32::new(0));
    let after_hits = Arc::new(AtomicU32::new(0));
    let interceptor = Arc::new(CountingInterceptor {
        before_hits: Arc::clone(&before_hits),
        after_hits: Arc::clone(&after_hits),
    });
    let mut pipeline = Pipeline::new().with_route_interceptor("/admin/", interceptor);
    let ctx = context();
    let headers = BTreeMap::new();
    let call = OperationCall { operation: String::from("op"), payload: Vec::new(), metadata: BTreeMap::new() };

    pipeline
        .invoke(PipelineRequest::new(&ctx, &call, &OkInvoker, &headers, "GET", "/public/health"))
        .await
        .expect("public route ok");
    assert_eq!(before_hits.load(Ordering::Relaxed), 0);
    assert_eq!(after_hits.load(Ordering::Relaxed), 0);

    pipeline
        .invoke(PipelineRequest::new(&ctx, &call, &OkInvoker, &headers, "GET", "/admin/users"))
        .await
        .expect("admin route ok");
    assert_eq!(before_hits.load(Ordering::Relaxed), 1);
    assert_eq!(after_hits.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn pipeline_attaches_typed_auth_principal_to_handler_context() {
    use orion_contracts::{BoxFuture, OperationInvoker};
    use orion_server::AuthHook;

    struct SubjectAuth;
    impl AuthHook for SubjectAuth {
        fn authenticate(
            &self,
            _headers: &BTreeMap<String, String>,
        ) -> Result<Option<String>, DomainError> {
            Ok(Some(String::from("user-77")))
        }
    }

    struct PrincipalEcho;
    impl OperationInvoker for PrincipalEcho {
        fn invoke<'a>(
            &'a self,
            ctx: &'a CallContext,
            _call: OperationCall,
        ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
            Box::pin(async move {
                let principal = ctx.principal().expect("principal attached");
                assert_eq!(principal.subject(), "user-77");
                Ok(OperationOutput { status: 200, payload: Vec::new(), metadata: BTreeMap::new() })
            })
        }
    }

    let mut pipeline = Pipeline::new().with_auth(Box::new(SubjectAuth));
    let ctx = context();
    let headers = BTreeMap::new();
    let call = OperationCall { operation: String::from("op"), payload: Vec::new(), metadata: BTreeMap::new() };
    let out = pipeline
        .invoke(PipelineRequest::new(&ctx, &call, &PrincipalEcho, &headers, "GET", "/docs"))
        .await
        .expect("pipeline ok");
    assert_eq!(out.status, 200);
}

#[tokio::test]
async fn global_interceptor_still_runs_when_route_interceptor_does_not_match() {
    let global_before = Arc::new(AtomicU32::new(0));
    let global_after = Arc::new(AtomicU32::new(0));
    let route_before = Arc::new(AtomicU32::new(0));
    let route_after = Arc::new(AtomicU32::new(0));

    let mut pipeline = Pipeline::new()
        .with_interceptor(Arc::new(CountingInterceptor {
            before_hits: Arc::clone(&global_before),
            after_hits: Arc::clone(&global_after),
        }))
        .with_route_interceptor(
            "/admin/",
            Arc::new(CountingInterceptor {
                before_hits: Arc::clone(&route_before),
                after_hits: Arc::clone(&route_after),
            }),
        );
    let ctx = context();
    let headers = BTreeMap::new();
    let call = OperationCall { operation: String::from("op"), payload: Vec::new(), metadata: BTreeMap::new() };

    pipeline
        .invoke(PipelineRequest::new(&ctx, &call, &OkInvoker, &headers, "GET", "/public/health"))
        .await
        .expect("public route runs global interceptor");
    assert_eq!(global_before.load(Ordering::Relaxed), 1);
    assert_eq!(global_after.load(Ordering::Relaxed), 1);
    assert_eq!(route_before.load(Ordering::Relaxed), 0);
    assert_eq!(route_after.load(Ordering::Relaxed), 0);
}
