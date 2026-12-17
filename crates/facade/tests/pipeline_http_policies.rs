//! Behavioral regression scenarios for body caps, route timeout statuses, and CORS preflight.

use std::collections::BTreeMap;
use std::future::Future;

use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind,
    OperationCall, OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency, TenantScope,
    Uuid,
};
use orion_facade::{Pipeline, PipelineRequest, RoutePolicy, RouteTable};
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
