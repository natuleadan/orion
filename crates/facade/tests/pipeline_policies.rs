//! Behavioral tests for route policies, CORS/CSRF/CSP and admission gates.

use std::collections::BTreeMap;

use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind,
    OperationCall, OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency, TenantScope,
    Uuid,
};
use orion_facade::{AuthHook, Pipeline, PipelineRequest, RoutePolicy, RouteTable};
use orion_facade::shared::SharedGuards;
use orion_resilience::{BruteForceProtector, TripGate, LoadShedder, RateLimiter};
use orion_security::{CorsPolicy, CredentialsMode};

#[derive(Debug)]
struct EchoInvoker;

impl OperationInvoker for EchoInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            Ok(OperationOutput {
                status: 200,
                payload: call.payload,
                metadata: BTreeMap::new(),
            })
        })
    }
}

#[derive(Debug)]
struct DenyAuth;

impl AuthHook for DenyAuth {
    fn authenticate(
        &self,
        _headers: &BTreeMap<String, String>,
    ) -> Result<Option<String>, DomainError> {
        Err(DomainError::new(
            ErrorKind::Unauthorized,
            "AUTH_DENIED",
            "no entry",
        ))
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

fn mk_call(operation: &str, payload: &[u8]) -> OperationCall {
    OperationCall {
        operation: operation.to_owned(),
        payload: payload.to_vec(),
        metadata: BTreeMap::new(),
    }
}

fn run<F>(f: F)
where
    F: std::future::Future<Output = ()>,
{
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("current-thread runtime")
        .block_on(f);
}

fn table_with(cors: CorsPolicy) -> RouteTable {
    RouteTable::new()
        .group(
            "web",
            RoutePolicy::new()
                .with_cors(cors)
                .with_csp("default-src 'self'"),
        )
        .route("/orders", "web")
}

fn cors() -> CorsPolicy {
    CorsPolicy::new(["https://app.example"], CredentialsMode::Include).expect("cors")
}

#[test]
fn route_cors_allows_listed_origin_and_blocks_unknown() {
    run(async {
        let invoker = EchoInvoker;
        let ctx = context();
        let call = mk_call("orders.create", b"{}");
        let mut pipeline = Pipeline::new().with_route_table(table_with(cors()));
        let mut headers = BTreeMap::new();
        headers.insert(String::from("origin"), String::from("https://app.example"));
        let request = PipelineRequest::new(&ctx, &call, &invoker, &headers, "POST", "/orders");
        let output = pipeline.invoke(request).await.expect("allowed origin");
        assert_eq!(
            output.metadata.get("access-control-allow-origin"),
            Some(&String::from("https://app.example"))
        );
        assert!(output.metadata.contains_key("content-security-policy"));

        let mut evil = BTreeMap::new();
        evil.insert(String::from("origin"), String::from("https://evil.test"));
        let evil_call = mk_call("orders.create", b"{}");
        let evil_req = PipelineRequest::new(&ctx, &evil_call, &invoker, &evil, "POST", "/orders");
        let err = pipeline.invoke(evil_req).await.expect_err("denied origin");
        assert_eq!(err.kind(), ErrorKind::Forbidden);
    });
}

#[test]
fn route_preflight_answers_options_with_cors_headers() {
    run(async {
        let empty_headers: BTreeMap<String, String> = BTreeMap::new();
        let invoker = EchoInvoker;
        let ctx = context();
        let call = mk_call("orders.list", b"{}");
        let mut pipeline = Pipeline::new().with_route_table(table_with(cors()));
        let mut headers = BTreeMap::new();
        headers.insert(String::from("origin"), String::from("https://app.example"));
        let request = PipelineRequest::new(&ctx, &call, &invoker, &headers, "OPTIONS", "/orders");
        let output = pipeline.invoke(request).await.expect("preflight");
        assert_eq!(output.status, 204);
        assert_eq!(
            output.metadata.get("access-control-allow-origin"),
            Some(&String::from("https://app.example"))
        );

        let bare = PipelineRequest::new(&ctx, &call, &invoker, &empty_headers, "OPTIONS", "/orders");
        let err = pipeline.invoke(bare).await.expect_err("no origin");
        assert_eq!(err.kind(), ErrorKind::MethodNotAllowed);
    });
}

#[test]
fn route_csrf_enforce_rejects_missing_token() {
    run(async {
        let invoker = EchoInvoker;
        let ctx = context();
        let call = mk_call("orders.create", b"{}");
        let table = RouteTable::new()
            .group("web", RoutePolicy::new())
            .route("/orders", "web");
        let mut pipeline = Pipeline::new().with_route_table(table);
        let mut headers = BTreeMap::new();
        headers.insert(String::from("cookie"), String::from("csrf_token=0123456789abcdef"));
        let request = PipelineRequest::new(&ctx, &call, &invoker, &headers, "POST", "/orders");
        let err = pipeline.invoke(request).await.expect_err("missing header token");
        assert_eq!(err.kind(), ErrorKind::Forbidden);

        let mut both = BTreeMap::new();
        both.insert(String::from("cookie"), String::from("csrf_token=0123456789abcdef"));
        both.insert(String::from("x-csrf-token"), String::from("0123456789abcdef"));
        let call2 = mk_call("orders.create", b"{}");
        let ok_req = PipelineRequest::new(&ctx, &call2, &invoker, &both, "POST", "/orders");
        pipeline.invoke(ok_req).await.expect("double-submit matches");
    });
}

#[test]
fn route_auth_modes_and_flag_gate() {
    run(async {
        let empty_headers: BTreeMap<String, String> = BTreeMap::new();
        let invoker = EchoInvoker;
        let ctx = context();
        let table = RouteTable::new()
            .group(
                "internal",
                RoutePolicy::new()
                    .with_auth_modes(&["api_key"])
                    .with_flag_gate("beta"),
            )
            .route("/admin", "internal");
        let call = mk_call("admin.ping", b"{}");
        let mut pipeline = Pipeline::new().with_route_table(table);
        let anon = PipelineRequest::new(&ctx, &call, &invoker, &empty_headers, "GET", "/admin");
        // Feature gate hides the route before auth modes are even checked.
        assert_eq!(
            pipeline.invoke(anon).await.expect_err("gated").kind(),
            ErrorKind::NotFound
        );

        let mut pipeline = Pipeline::new()
            .with_route_table(
                RouteTable::new()
                    .group("internal", RoutePolicy::new().with_auth_modes(&["api_key"]))
                    .route("/admin", "internal"),
            )
            .with_features(&["beta"]);
        let call2 = mk_call("admin.ping", b"{}");
        let naked = PipelineRequest::new(&ctx, &call2, &invoker, &empty_headers, "GET", "/admin");
        assert_eq!(
            pipeline.invoke(naked).await.expect_err("no credential").kind(),
            ErrorKind::Unauthorized
        );
        let mut keyed = BTreeMap::new();
        keyed.insert(String::from("x-api-key"), String::from("sk-test"));
        let call3 = mk_call("admin.ping", b"{}");
        let authed = PipelineRequest::new(&ctx, &call3, &invoker, &keyed, "GET", "/admin");
        pipeline.invoke(authed).await.expect("api key present");
    });
}

#[test]
fn route_max_bytes_overrides_pipeline_default() {
    run(async {
        let invoker = EchoInvoker;
        let ctx = context();
        let table = RouteTable::new()
            .group("tight", RoutePolicy::new().with_max_bytes(4))
            .route("/upload", "tight");
        let mut pipeline = Pipeline::new()
            .with_max_body_bytes(1_000_000)
            .with_route_table(table);
        let mut headers = BTreeMap::new();
        headers.insert(String::from("content-length"), String::from("100"));
        let call = mk_call("files.upload", b"{}");
        let request = PipelineRequest::new(&ctx, &call, &invoker, &headers, "POST", "/upload");
        assert_eq!(
            pipeline.invoke(request).await.expect_err("over route cap").kind(),
            ErrorKind::InvalidInput
        );
    });
}

#[test]
fn load_shedder_rejects_when_saturated() {
    run(async {
        let empty_headers: BTreeMap<String, String> = BTreeMap::new();
        let invoker = EchoInvoker;
        let ctx = context();
        let call = mk_call("orders.list", b"{}");
        let mut pipeline = Pipeline::new().with_load_shedder(LoadShedder::new(0));
        let request = PipelineRequest::new(&ctx, &call, &invoker, &empty_headers, "GET", "/o");
        let err = pipeline.invoke(request).await.expect_err("shed");
        assert_eq!(err.kind(), ErrorKind::Unavailable);
    });
}

#[test]
fn brute_force_locks_after_repeated_auth_failures() {
    run(async {
        let empty_headers: BTreeMap<String, String> = BTreeMap::new();
        let invoker = EchoInvoker;
        let ctx = context();
        let mut pipeline = Pipeline::new()
            .with_auth(Box::new(DenyAuth))
            .with_brute_force(BruteForceProtector::new(1, 60_000));
        let call = mk_call("auth.login", b"{}");
        let first = PipelineRequest::new(&ctx, &call, &invoker, &empty_headers, "POST", "/login");
        assert_eq!(
            pipeline.invoke(first).await.expect_err("bad credentials").kind(),
            ErrorKind::Unauthorized
        );
        let call2 = mk_call("auth.login", b"{}");
        let second = PipelineRequest::new(&ctx, &call2, &invoker, &empty_headers, "POST", "/login");
        assert_eq!(
            pipeline.invoke(second).await.expect_err("locked").kind(),
            ErrorKind::RateLimited
        );
    });
}

#[test]
fn shared_rate_quota_is_consumed_across_pipelines() {
    run(async {
        let bundle =
            SharedGuards::new().with_pre_rate_limiter(RateLimiter::new(1, 60_000));
        let invoker = EchoInvoker;
        let ctx = context();
        let empty: BTreeMap<String, String> = BTreeMap::new();
        let mut first = Pipeline::new().with_shared_bundle(&bundle);
        let call = mk_call("orders.create", b"{}");
        let req = PipelineRequest::new(&ctx, &call, &invoker, &empty, "POST", "/orders");
        first.invoke(req).await.expect("first consumes the permit");
        let mut second = Pipeline::new().with_shared_bundle(&bundle);
        let call2 = mk_call("orders.create", b"{}");
        let req2 = PipelineRequest::new(&ctx, &call2, &invoker, &empty, "POST", "/orders");
        assert_eq!(
            second.invoke(req2).await.expect_err("quota exhausted").kind(),
            ErrorKind::RateLimited
        );
        // Owned guards stay isolated: separate pipelines do not share.
        let mut lone_a = Pipeline::new().with_pre_rate_limit(RateLimiter::new(1, 60_000));
        let call3 = mk_call("orders.create", b"{}");
        let req3 = PipelineRequest::new(&ctx, &call3, &invoker, &empty, "POST", "/orders");
        lone_a.invoke(req3).await.expect("owned first passes");
        let mut lone_b = Pipeline::new().with_pre_rate_limit(RateLimiter::new(1, 60_000));
        let call4 = mk_call("orders.create", b"{}");
        let req4 = PipelineRequest::new(&ctx, &call4, &invoker, &empty, "POST", "/orders");
        lone_b.invoke(req4).await.expect("owned second passes");
    });
}

#[test]
fn shared_breaker_tripped_by_one_pipeline_blocks_the_next() {
    #[derive(Debug)]
    struct Failer;
    impl OperationInvoker for Failer {
        fn invoke<'a>(
            &'a self,
            _ctx: &'a CallContext,
            _call: OperationCall,
        ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
            Box::pin(async {
                Err(DomainError::new(
                    ErrorKind::Internal,
                    "INVOKER_FAILURE",
                    "operation failed",
                ))
            })
        }
    }
    #[derive(Debug)]
    struct CountingEcho {
        calls: std::sync::Arc<std::sync::atomic::AtomicU32>,
    }
    impl OperationInvoker for CountingEcho {
        fn invoke<'a>(
            &'a self,
            _ctx: &'a CallContext,
            call: OperationCall,
        ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
            self.calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async move {
                Ok(OperationOutput {
                    status: 200,
                    payload: call.payload,
                    metadata: BTreeMap::new(),
                })
            })
        }
    }
    run(async {
        let bundle = SharedGuards::new().with_breaker(TripGate::new(1, 60_000));
        let ctx = context();
        let empty: BTreeMap<String, String> = BTreeMap::new();
        let failing = Failer;
        let mut first = Pipeline::new().with_shared_bundle(&bundle);
        let call = mk_call("orders.create", b"{}");
        let req = PipelineRequest::new(&ctx, &call, &failing, &empty, "POST", "/orders");
        first.invoke(req).await.expect_err("handler fails and trips");
        let echo = CountingEcho {
            calls: std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0)),
        };
        let mut second = Pipeline::new().with_shared_bundle(&bundle);
        let call2 = mk_call("orders.create", b"{}");
        let req2 = PipelineRequest::new(&ctx, &call2, &echo, &empty, "POST", "/orders");
        second.invoke(req2).await.expect_err("breaker open");
        assert_eq!(echo.calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    });
}
