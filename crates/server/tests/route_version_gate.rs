//! Per-route API version gate precedence and rejection.

#![cfg(feature = "rest")]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, OperationCall,
    OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency, TenantScope, Uuid,
};
use orion_server::{Pipeline, PipelineRequest, RoutePolicy, RouteTable};
use orion_transport_rest::ApiVersion;

fn context() -> CallContext {
    CallContext::new(
        TenantScope::Global,
        CorrelationId::new(Uuid::from_bytes([13; 16])),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Authenticated,
    )
}

#[derive(Debug)]
struct CountingInvoker {
    calls: Arc<AtomicU32>,
}

impl OperationInvoker for CountingInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            Ok(OperationOutput { status: 200, payload: b"ok".to_vec(), metadata: BTreeMap::new() })
        })
    }
}

fn header(name: &str, value: &str) -> BTreeMap<String, String> {
    BTreeMap::from([(String::from(name), String::from(value))])
}

#[derive(Clone, Copy)]
enum Expect {
    Accept,
    Reject,
}

fn run_case(path: &str, prefix: &str, headers: &BTreeMap<String, String>, expect: Expect) {
    let ctx = context();
    let calls = Arc::new(AtomicU32::new(0));
    let invoker = CountingInvoker { calls: Arc::clone(&calls) };
    let table = RouteTable::new()
        .group("orders", RoutePolicy::new().with_required_version(ApiVersion::new(2)))
        .route(prefix, "orders");
    let mut pipeline = Pipeline::new().with_route_table(table);
    let call = OperationCall { operation: String::from("orders.list"), payload: Vec::new(), metadata: BTreeMap::new() };
    let result = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(pipeline.invoke(PipelineRequest::new(&ctx, &call, &invoker, headers, "GET", path)));
    if matches!(expect, Expect::Accept) {
        assert!(result.is_ok(), "expected accepted for {path} {headers:?}: {result:?}");
        assert_eq!(calls.load(Ordering::SeqCst), 1, "handler runs once for accepted version");
    } else {
        let error = result.expect_err("expected version rejection");
        assert_eq!(error.code(), "ROUTE_VERSION_MISMATCH", "stable version mismatch code");
        assert_eq!(error.kind().http_status(), 404, "version mismatch status");
        assert_eq!(calls.load(Ordering::SeqCst), 0, "handler never runs for rejected version");
    }
}

#[test]
fn required_version_accepts_header_media_and_path_and_rejects_mismatch() {
    let empty = BTreeMap::new();
    run_case("/orders", "/orders", &header("accept-version", "v2"), Expect::Accept);
    run_case("/orders", "/orders", &header("accept-version", "v1"), Expect::Reject);
    run_case("/orders", "/orders", &empty, Expect::Reject);

    let media_ok = header("accept", "application/json; version=v2");
    run_case("/orders", "/orders", &media_ok, Expect::Accept);
    let media_bad = header("accept", "application/json; version=v1");
    run_case("/orders", "/orders", &media_bad, Expect::Reject);

    run_case("/v2/orders", "/v2/orders", &empty, Expect::Accept);
    run_case("/orders", "/orders", &header("accept-version", "v2"), Expect::Accept);
    // Header precedes path: a v1 header overrides a /v2 path.
    run_case("/v2/orders", "/v2/orders", &header("accept-version", "v1"), Expect::Reject);
}
