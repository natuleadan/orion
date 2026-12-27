//! Behavioral regression scenarios for body caps, route timeout statuses, and CORS preflight.

use std::collections::BTreeMap;
use std::future::Future;

use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind,
    OperationCall, OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency, TenantScope,
    Uuid,
};
use orion_server::{Pipeline, PipelineRequest, RoutePolicy, RouteTable};
use orion_resilience::TripGate;
use orion_security::{CorsPolicy, CredentialsMode};
use orion_transport_rest::error::TimeoutStatus;

fn run<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(future)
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
struct SlowInvoker;

impl OperationInvoker for SlowInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async {
            tokio::time::sleep(std::time::Duration::from_millis(60)).await;
            Ok(OperationOutput {
                status: 200,
                payload: Vec::new(),
                metadata: BTreeMap::new(),
            })
        })
    }
}

fn mk_call(operation: &str, payload: &[u8]) -> OperationCall {
    OperationCall {
        operation: String::from(operation),
        payload: payload.to_vec(),
        metadata: BTreeMap::new(),
    }
}

#[test]
fn actual_payload_exceeding_route_cap_returns_413_without_content_length() {
    run(async {
        let invoker = EchoInvoker;
        let ctx = context();
        let table = RouteTable::new()
            .group("tight", RoutePolicy::new().with_max_bytes(4))
            .route("/upload", "tight");
        let mut pipeline = Pipeline::new()
            .with_max_body_bytes(1_000_000)
            .with_route_table(table);
        let empty = BTreeMap::new();
        let call = mk_call("files.upload", b"12345");
        let err = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &invoker, &empty, "POST", "/upload"))
            .await
            .expect_err("actual body > max returns 413 even without Content-Length");
        assert_eq!(err.kind(), ErrorKind::PayloadTooLarge);
        assert_eq!(err.kind().http_status(), 413);
    });
}

#[test]
fn route_timeout_status_408_skips_breaker_while_504_trips_it() {
    run(async {
        let ctx = context();
        let empty = BTreeMap::new();
        let table = RouteTable::new()
            .group(
                "client",
                RoutePolicy::new()
                    .with_timeout_ms(10)
                    .with_timeout_status(TimeoutStatus::RequestTimeout),
            )
            .group(
                "upstream",
                RoutePolicy::new()
                    .with_timeout_ms(10)
                    .with_timeout_status(TimeoutStatus::GatewayTimeout),
            )
            .route("/client-slow", "client")
            .route("/upstream-slow", "upstream");

        let call_c = mk_call("slow.client", b"");
        let mut p408 = Pipeline::new()
            .with_route_table(table.clone())
            .with_breaker(TripGate::new(1, 60_000));
        let err408 = p408
            .invoke(PipelineRequest::new(&ctx, &call_c, &SlowInvoker, &empty, "GET", "/client-slow"))
            .await
            .expect_err("408 timeout");
        assert_eq!(err408.kind(), ErrorKind::RequestTimeout);
        assert_eq!(err408.kind().http_status(), 408);
        let second_408 = p408
            .invoke(PipelineRequest::new(&ctx, &call_c, &SlowInvoker, &empty, "GET", "/client-slow"))
            .await
            .expect_err("408 stays non-server failure");
        assert_eq!(second_408.kind().http_status(), 408);

        let mut p504 = Pipeline::new()
            .with_route_table(table)
            .with_breaker(TripGate::new(1, 60_000));
        let call_u = mk_call("slow.upstream", b"");
        let err504 = p504
            .invoke(PipelineRequest::new(&ctx, &call_u, &SlowInvoker, &empty, "GET", "/upstream-slow"))
            .await
            .expect_err("504 timeout");
        assert_eq!(err504.kind(), ErrorKind::Timeout);
        assert_eq!(err504.kind().http_status(), 504);
        let tripped = p504
            .invoke(PipelineRequest::new(&ctx, &call_u, &SlowInvoker, &empty, "GET", "/upstream-slow"))
            .await
            .expect("global breaker opens after 504 as a 503 output");
        assert_eq!(tripped.status, 503, "open global breaker maps to 503");
        assert!(tripped.metadata.contains_key("Retry-After"), "open global breaker carries Retry-After: {:?}", tripped.metadata);
    });
}

#[test]
fn cors_preflight_validates_method_headers_wildcard_and_lets_bare_options_reach_handler() {
    run(async {
        let invoker = EchoInvoker;
        let ctx = context();
        let call = mk_call("orders.options", b"{}");
        let policy = CorsPolicy::new(["https://*.example.com"], CredentialsMode::Omit)
            .expect("wildcard policy")
            .with_allowed_methods(["GET", "POST"])
            .with_allowed_headers(["content-type"])
            .with_max_age_secs(300);
        let table = RouteTable::new()
            .group("api", RoutePolicy::new().with_cors(policy))
            .route("/orders", "api");
        let mut pipeline = Pipeline::new().with_route_table(table);

        let empty = BTreeMap::new();
        let discovery = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &invoker, &empty, "OPTIONS", "/orders"))
            .await
            .expect("bare OPTIONS proceeds to handler");
        assert_eq!(discovery.status, 200);

        let ok_headers = BTreeMap::from([
            (String::from("origin"), String::from("https://sub.example.com")),
            (String::from("access-control-request-method"), String::from("POST")),
            (String::from("access-control-request-headers"), String::from("Content-Type")),
        ]);
        let preflight_ok = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &invoker, &ok_headers, "OPTIONS", "/orders"))
            .await
            .expect("wildcard preflight");
        assert_eq!(preflight_ok.status, 204);
        assert_eq!(
            preflight_ok.metadata.get("access-control-max-age").map(String::as_str),
            Some("300")
        );

        let bad_method = BTreeMap::from([
            (String::from("origin"), String::from("https://sub.example.com")),
            (String::from("access-control-request-method"), String::from("DELETE")),
        ]);
        assert_eq!(
            pipeline
                .invoke(PipelineRequest::new(&ctx, &call, &invoker, &bad_method, "OPTIONS", "/orders"))
                .await
                .expect_err("disallowed method")
                .kind(),
            ErrorKind::Forbidden
        );

        let bad_header = BTreeMap::from([
            (String::from("origin"), String::from("https://sub.example.com")),
            (String::from("access-control-request-method"), String::from("POST")),
            (String::from("access-control-request-headers"), String::from("x-evil")),
        ]);
        assert_eq!(
            pipeline
                .invoke(PipelineRequest::new(&ctx, &call, &invoker, &bad_header, "OPTIONS", "/orders"))
                .await
                .expect_err("disallowed header")
                .kind(),
            ErrorKind::Forbidden
        );
    });
}

#[test]
fn cors_preflight_vary_expose_head_default_and_private_network() {
    run(async {
        let invoker = EchoInvoker;
        let ctx = context();
        let call = mk_call("orders.options", b"{}");
        let policy = CorsPolicy::new(["https://app.example.com"], CredentialsMode::Omit)
            .expect("strict policy")
            .with_expose_headers(["x-total-count", "x-request-id"]);
        assert!(policy.allows_method("HEAD"), "HEAD is a default CORS method");
        let table = RouteTable::new()
            .group("api", RoutePolicy::new().with_cors(policy))
            .route("/orders", "api");
        let mut pipeline = Pipeline::new().with_route_table(table);

        let preflight_headers = BTreeMap::from([
            (String::from("origin"), String::from("https://app.example.com")),
            (String::from("access-control-request-method"), String::from("HEAD")),
            (
                String::from("access-control-request-private-network"),
                String::from("true"),
            ),
        ]);
        let preflight = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &invoker, &preflight_headers, "OPTIONS", "/orders"))
            .await
            .expect("preflight with private-network request");
        assert_eq!(preflight.status, 204);
        assert_eq!(
            preflight.metadata.get("vary").map(String::as_str),
            Some("Access-Control-Request-Method, Access-Control-Request-Headers, Origin, Access-Control-Request-Private-Network")
        );
        assert_eq!(
            preflight.metadata.get("access-control-expose-headers").map(String::as_str),
            Some("x-total-count, x-request-id")
        );
        assert_eq!(
            preflight.metadata.get("access-control-allow-private-network").map(String::as_str),
            Some("true"),
            "validated private-network preflight is granted"
        );

        let simple_headers = BTreeMap::from([(
            String::from("origin"),
            String::from("https://app.example.com"),
        )]);
        let simple = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &invoker, &simple_headers, "GET", "/orders"))
            .await
            .expect("simple request");
        assert_eq!(
            simple.metadata.get("access-control-expose-headers").map(String::as_str),
            Some("x-total-count, x-request-id"),
            "expose headers ride simple responses too"
        );
        assert_eq!(simple.metadata.get("vary").map(String::as_str), Some("Origin"));
    });
}

#[derive(Debug)]
struct TokenSpyInvoker {
    observed: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl OperationInvoker for TokenSpyInvoker {
    fn invoke<'a>(
        &'a self,
        ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            let token = ctx.cancellation().clone();
            let observed = std::sync::Arc::clone(&self.observed);
            tokio::spawn(async move {
                loop {
                    if token.is_cancelled() {
                        observed.store(true, std::sync::atomic::Ordering::SeqCst);
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
            });
            std::future::pending::<()>().await;
            unreachable!("pending forever")
        })
    }
}

#[test]
fn pipeline_timeout_cancels_attempt_child_token_only() {
    run(async {
        let observed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let invoker = TokenSpyInvoker {
            observed: std::sync::Arc::clone(&observed),
        };
        let ctx = context();
        let call = mk_call("orders.slow", b"{}");
        let mut pipeline = Pipeline::new().with_timeout_ms(10);
        let outcome = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &invoker, &BTreeMap::new(), "GET", "/orders"))
            .await;
        assert!(outcome.is_err(), "slow handler times out: {outcome:?}");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !observed.load(std::sync::atomic::Ordering::SeqCst) {
            assert!(std::time::Instant::now() < deadline, "detached task never observed cancellation");
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        assert!(
            !ctx.cancellation().is_cancelled(),
            "parent token must survive an attempt timeout"
        );
    });
}

#[derive(Debug)]
struct FailOnceInvoker {
    calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    status: u16,
}

impl OperationInvoker for FailOnceInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        let n = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let status = self.status;
        Box::pin(async move {
            if n == 0 {
                let kind = if status >= 500 { ErrorKind::Internal } else { ErrorKind::Forbidden };
                Err(DomainError::new(kind, "TEST_FAIL", "first call fails"))
            } else {
                Ok(OperationOutput { status: 200, payload: call.payload, metadata: BTreeMap::new() })
            }
        })
    }
}

#[derive(Debug)]
struct Always503Invoker;

impl OperationInvoker for Always503Invoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async {
            Ok(OperationOutput { status: 503, payload: b"down".to_vec(), metadata: BTreeMap::new() })
        })
    }
}

#[test]
fn rate_limit_success_headers_and_suppression() {
    run(async {
        let ctx = context();
        let call = mk_call("orders.list", b"{}");
        let headers = BTreeMap::new();
        let mut pipeline = Pipeline::new()
            .with_pre_rate_limit(orion_resilience::RateLimiter::new(2, 60_000))
            .with_rate_limit_headers(orion_server::RateLimitHeaderMode::SuccessAndRejection);
        let first = pipeline.invoke(PipelineRequest::new(&ctx, &call, &EchoInvoker, &headers, "GET", "/orders")).await.expect("first admitted");
        assert_eq!(first.metadata.get("RateLimit-Limit").map(String::as_str), Some("2"));
        assert_eq!(first.metadata.get("RateLimit-Remaining").map(String::as_str), Some("1"));
        let second = pipeline.invoke(PipelineRequest::new(&ctx, &call, &EchoInvoker, &headers, "GET", "/orders")).await.expect("second admitted");
        assert_eq!(second.metadata.get("RateLimit-Remaining").map(String::as_str), Some("0"));

        let mut suppressed = Pipeline::new()
            .with_pre_rate_limit(orion_resilience::RateLimiter::new(1, 60_000))
            .with_rate_limit_headers(orion_server::RateLimitHeaderMode::Suppressed);
        let first = suppressed.invoke(PipelineRequest::new(&ctx, &call, &EchoInvoker, &headers, "GET", "/orders")).await.expect("first admitted");
        assert!(!first.metadata.keys().any(|k| k.starts_with("RateLimit")), "no rate headers on success: {:?}", first.metadata);
        let rejected = suppressed.invoke(PipelineRequest::new(&ctx, &call, &EchoInvoker, &headers, "GET", "/orders")).await.expect("rejection output");
        assert_eq!(rejected.status, 429);
        assert!(rejected.metadata.contains_key("Retry-After"), "Retry-After stays: {:?}", rejected.metadata);
        assert!(!rejected.metadata.keys().any(|k| k.starts_with("RateLimit")), "no rate headers on rejection: {:?}", rejected.metadata);
    });
}

#[test]
fn quota_refund_policies_decide_at_final_outcome() {
    run(async {
        let ctx = context();
        let call = mk_call("orders.list", b"{}");
        let headers = BTreeMap::new();

        // SkipFailed: a 403 failure refunds the single permit.
        let invoker = FailOnceInvoker { calls: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)), status: 403 };
        let mut pipeline = Pipeline::new()
            .with_pre_rate_limit(orion_resilience::RateLimiter::new(1, 60_000))
            .with_quota_refund_policy(orion_server::QuotaRefundPolicy::SkipFailed);
        assert!(pipeline.invoke(PipelineRequest::new(&ctx, &call, &invoker, &headers, "GET", "/orders")).await.is_err());
        let second = pipeline.invoke(PipelineRequest::new(&ctx, &call, &invoker, &headers, "GET", "/orders")).await.expect("refunded permit admits");
        assert_eq!(second.status, 200);

        // CountAll: no refund; the second call is quota-rejected.
        let invoker = FailOnceInvoker { calls: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)), status: 403 };
        let mut pipeline = Pipeline::new()
            .with_pre_rate_limit(orion_resilience::RateLimiter::new(1, 60_000))
            .with_quota_refund_policy(orion_server::QuotaRefundPolicy::CountAll);
        assert!(pipeline.invoke(PipelineRequest::new(&ctx, &call, &invoker, &headers, "GET", "/orders")).await.is_err());
        let rejected = pipeline.invoke(PipelineRequest::new(&ctx, &call, &invoker, &headers, "GET", "/orders")).await.expect("rejection output");
        assert_eq!(rejected.status, 429);

        // ServerErrorOnly (default): Err(500) refunds, Ok(503) does not.
        let invoker = FailOnceInvoker { calls: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)), status: 500 };
        let mut pipeline = Pipeline::new().with_pre_rate_limit(orion_resilience::RateLimiter::new(1, 60_000));
        assert!(pipeline.invoke(PipelineRequest::new(&ctx, &call, &invoker, &headers, "GET", "/orders")).await.is_err());
        let second = pipeline.invoke(PipelineRequest::new(&ctx, &call, &invoker, &headers, "GET", "/orders")).await.expect("500 refund admits");
        assert_eq!(second.status, 200);

        let mut pipeline = Pipeline::new().with_pre_rate_limit(orion_resilience::RateLimiter::new(1, 60_000));
        let first = pipeline.invoke(PipelineRequest::new(&ctx, &call, &Always503Invoker, &headers, "GET", "/orders")).await.expect("first 503 output");
        assert_eq!(first.status, 503);
        let second = pipeline.invoke(PipelineRequest::new(&ctx, &call, &Always503Invoker, &headers, "GET", "/orders")).await.expect("quota rejection output");
        assert_eq!(second.status, 429, "Ok(503) must not refund under the default policy");
    });
}

#[test]
fn dynamic_cap_applies_on_pre_auth_rail_and_long_keys_are_bounded() {
    run(async {
        let ctx = context();
        let call = mk_call("orders.list", b"{}");
        let headers = BTreeMap::new();
        let limiter = orion_resilience::RateLimiter::new(100, 60_000)
            .with_ceiling_resolver(orion_resilience::quota::QuotaCeilingResolver::new(|_key| 1));
        let mut pipeline = Pipeline::new().with_pre_rate_limit(limiter);
        assert!(pipeline.invoke(PipelineRequest::new(&ctx, &call, &EchoInvoker, &headers, "GET", "/orders")).await.is_ok());
        let rejected = pipeline.invoke(PipelineRequest::new(&ctx, &call, &EchoInvoker, &headers, "GET", "/orders")).await.expect("rejection output");
        assert_eq!(rejected.status, 429, "dynamic cap of 1 must deny the second pre-auth call");

        // Long custom keys: hashed stably, distinct long keys stay distinct.
        let long_a = "a".repeat(200);
        let long_b = format!("{}b", "a".repeat(199));
        let mut pipeline = Pipeline::new()
            .with_pre_rate_limit(orion_resilience::RateLimiter::new(1, 60_000))
            .with_rate_key_resolver(|_ctx, headers| headers.get("x-tenant").cloned());
        let hdrs_a = BTreeMap::from([(String::from("x-tenant"), long_a.clone())]);
        assert!(pipeline.invoke(PipelineRequest::new(&ctx, &call, &EchoInvoker, &hdrs_a, "GET", "/orders")).await.is_ok());
        let second = pipeline.invoke(PipelineRequest::new(&ctx, &call, &EchoInvoker, &hdrs_a, "GET", "/orders")).await.expect("same long key rejected");
        assert_eq!(second.status, 429, "same long key shares the hashed bucket");
        let hdrs_b = BTreeMap::from([(String::from("x-tenant"), long_b)]);
        assert!(pipeline.invoke(PipelineRequest::new(&ctx, &call, &EchoInvoker, &hdrs_b, "GET", "/orders")).await.is_ok(), "distinct long key gets its own bucket");
    });
}

#[test]
fn signed_cursor_parity_with_data_layer() {
    let key = [9u8; 32];
    let token = orion_data::sign_cursor(&key, &40u64.to_le_bytes());
    let policy = orion_transport_rest::pagination::PaginationPolicy::signed_cursor(key);
    let request = orion_transport_rest::HttpRequest::new(
        orion_transport_rest::method::HttpMethod::Get,
        "/items",
        &format!("cursor={token}&limit=5"),
        &[],
        b"",
        0,
    );
    let parsed = orion_transport_rest::pagination::extract_pagination_with_policy(&request, &policy)
        .expect("data-signed cursor verifies in transport extractor");
    assert_eq!(parsed.offset(), 40);
}
