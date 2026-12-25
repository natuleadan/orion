//! Integration tests for eager DI builder boot, durable scopes, pre-handler filters,
//! pagination/correlation envelopes, `ServerTimeouts`, and admin/serverless parity.

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use orion_contracts::{
    AccessLogMode, BoxFuture, CallContext, CorrelationId, CursorEnvelope, DomainError, ErrorKind,
    LogSink, OperationCall, OperationInvoker, OperationOutput, PageEnvelope, ProjectionRole,
    ReadConsistency, TenantScope, Uuid,
};
use orion_contracts::observe::{ExportOutcome, FinishedSpan, SpanExporter, TraceState};
use orion_facade::interceptor::ErrorRecoverer;
use orion_facade::pipeline::{AuthHook, Pipeline, PipelineRequest};
use orion_facade::route_policies::{CsrfEnforcement, RoutePolicy, RouteTable};
use orion_facade::serverless::{ServerlessApp, ServerlessRequest};
use orion_facade::{
    AppBuilder, BindAddress, ConnectionAdmission, DurableScopeId, ScopedProviderRegistry,
    ServerTimeouts, StartMode, cursor_page_response, page_response,
};
use orion_runtime::{RuntimeError, Scope, ProviderCatalog};

#[derive(Debug, Default)]
struct MemSink(Arc<std::sync::Mutex<Vec<String>>>);

impl LogSink for MemSink {
    fn emit(&self, line: &str) {
        self.0.lock().expect("sink lock").push(String::from(line));
    }
}

#[derive(Debug, Default)]
struct VecSpanExporter(Arc<std::sync::Mutex<Vec<FinishedSpan>>>);

impl SpanExporter for VecSpanExporter {
    fn export(
        &self,
        spans: &[FinishedSpan],
        _state: Option<&TraceState<'_>>,
    ) -> Result<ExportOutcome, DomainError> {
        let mut captured = self
            .0
            .lock()
            .map_err(|_poisoned| DomainError::new(ErrorKind::Internal, "TEST_SPANS_LOCK", "spans lock"))?;
        captured.extend_from_slice(spans);
        Ok(ExportOutcome::Accepted)
    }
}

#[derive(Debug)]
struct NoopFilter {
    calls: Arc<AtomicUsize>,
}

impl ErrorRecoverer for NoopFilter {
    fn try_recover<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _err: &'a DomainError,
    ) -> BoxFuture<'a, Option<OperationOutput>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::Relaxed);
            None
        })
    }
}

#[derive(Debug)]
struct SlowOrNormalInvoker;

impl OperationInvoker for SlowOrNormalInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            if call.operation.contains("/slow") {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            if call.operation.contains("/fail") {
                return Err(DomainError::new(
                    ErrorKind::InvalidInput,
                    "ORDER_INVALID",
                    "order rejected",
                ));
            }
            Ok(OperationOutput { status: 200, payload: b"ok".to_vec(), metadata: BTreeMap::new() })
        })
    }
}

#[derive(Debug)]
struct RejectAuth;

impl AuthHook for RejectAuth {
    fn authenticate(&self, headers: &BTreeMap<String, String>) -> Result<Option<String>, DomainError> {
        if headers.contains_key("authorization") {
            return Err(DomainError::new(
                ErrorKind::Unauthorized,
                "AUTH_TOKEN_EXPIRED",
                "expired bearer",
            ));
        }
        Ok(None)
    }
}

#[derive(Debug)]
struct RecoverPreFilter {
    seen_codes: Arc<std::sync::Mutex<Vec<String>>>,
}

impl ErrorRecoverer for RecoverPreFilter {
    fn try_recover<'a>(
        &'a self,
        _ctx: &'a CallContext,
        err: &'a DomainError,
    ) -> BoxFuture<'a, Option<OperationOutput>> {
        Box::pin(async move {
            self.seen_codes.lock().expect("codes lock").push(String::from(err.code()));
            let mut metadata = BTreeMap::new();
            metadata.insert(String::from("x-filtered-code"), String::from(err.code()));
            Some(OperationOutput {
                status: 299,
                payload: b"recovered-pre".to_vec(),
                metadata,
            })
        })
    }
}

#[test]
fn builder_runs_eager_di_and_registry_shares_durable_scopes_across_requests() {
    #[derive(Debug)]
    struct EagerCfg;
    #[derive(Debug)]
    struct ReqOnly;

    let built_count = Arc::new(AtomicUsize::new(0));
    let built_ref = Arc::clone(&built_count);
    let mut container = ProviderCatalog::new();
    container
        .register_eager(vec![], move || {
            built_ref.fetch_add(1, Ordering::Relaxed);
            EagerCfg
        })
        .expect("register eager");
    let _app = AppBuilder::new()
        .with_mode(StartMode::Embedded)
        .with_service_container(container)
        .build()
        .expect("build succeeds after eager verification");
    assert_eq!(built_count.load(Ordering::Relaxed), 1, "AppBuilder::build initializes eager singleton");

    let mut invalid = ProviderCatalog::new();
    invalid.register(Scope::RequestScope, vec![], || ReqOnly);
    invalid.register(Scope::Singleton, vec![std::any::TypeId::of::<ReqOnly>()], || EagerCfg);
    let err = AppBuilder::new()
        .with_mode(StartMode::Embedded)
        .with_service_container(invalid)
        .build()
        .expect_err("scope violation aborts build eagerly");
    assert_eq!(err, DomainError::from(RuntimeError::SingletonRequestCapture));

    let registry = ScopedProviderRegistry::new();
    let constructions = Arc::new(AtomicUsize::new(0));
    let count_ref = Arc::clone(&constructions);
    registry
        .register(move |ctx| {
            let seq = count_ref.fetch_add(1, Ordering::Relaxed);
            Arc::new(format!("{seq}:{}", ctx.correlation_id().get().as_bytes()[0]))
        })
        .expect("register factory");

    let group_a = DurableScopeId::new("batch-alpha").expect("valid group");
    let group_b = DurableScopeId::new("batch-beta").expect("valid group");
    assert!(DurableScopeId::new("").is_err());

    let ctx_1 = CallContext::new(
        TenantScope::Global,
        orion_contracts::CorrelationId::new(Uuid::from_bytes([1; 16])),
        orion_contracts::CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Authenticated,
    );
    let ctx_2 = CallContext::new(
        TenantScope::Global,
        CorrelationId::new(Uuid::from_bytes([2; 16])),
        orion_contracts::CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Authenticated,
    );
    let v1 = registry.get_durable::<String>(&group_a, &ctx_1).expect("ok").expect("present");
    let v2 = registry.get_durable::<String>(&group_a, &ctx_2).expect("ok").expect("present");
    assert!(Arc::ptr_eq(&v1, &v2), "different requests sharing DurableScopeId share the same instance");
    let v_other = registry.get_durable::<String>(&group_b, &ctx_2).expect("ok").expect("present");
    assert!(!Arc::ptr_eq(&v1, &v_other), "distinct groups isolate instances");
    assert_eq!(registry.durable_scope_count(), 2);
    assert!(registry.evict_durable(&group_a));
    assert_eq!(registry.durable_scope_count(), 1);
}

#[tokio::test]
async fn error_recoverers_catch_pre_handler_auth_and_validation_errors() {
    use orion_contracts::{
        Constraint, FieldDescriptor, Presence, PrimitiveKind, SchemaDescriptor, SchemaNode,
        Sensitivity, UnknownFieldsPolicy,
    };

    static STR: SchemaNode = SchemaNode::Primitive(PrimitiveKind::Str);
    static FIELDS: &[FieldDescriptor] = &[FieldDescriptor {
        name: "name",
        alias: None,
        schema: &STR,
        presence: Presence::Required,
        sensitivity: Sensitivity::Normal,
        constraints: &[Constraint::NonBlank],
        default_value: None,
        min_role: ProjectionRole::Public,
    }];
    static BODY_SCHEMA: SchemaDescriptor = SchemaDescriptor {
        name: "CreateItem",
        unknown_fields: UnknownFieldsPolicy::Reject,
        fields: FIELDS,
    };

    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let table = RouteTable::new()
        .group(
            "items",
            RoutePolicy::new()
                .with_csrf(CsrfEnforcement::Disabled)
                .with_body_schema(&BODY_SCHEMA),
        )
        .route("/items", "items");
    let mut pipeline = Pipeline::new()
        .with_auth(Box::new(RejectAuth))
        .with_route_table(table)
        .with_error_recoverer(Arc::new(RecoverPreFilter { seen_codes: Arc::clone(&seen) }));

    let ctx = CallContext::new(
        TenantScope::Global,
        CorrelationId::new(Uuid::from_bytes([7; 16])),
        orion_contracts::CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Public,
    );
    let call_auth = OperationCall {
        operation: String::from("GET /items"),
        payload: Vec::new(),
        metadata: BTreeMap::new(),
    };
    let mut bad_auth_headers = BTreeMap::new();
    bad_auth_headers.insert(String::from("authorization"), String::from("Bearer expired"));
    let req_auth = PipelineRequest::new(&ctx, &call_auth, &SlowOrNormalInvoker, &bad_auth_headers, "GET", "/items");
    let out_auth = pipeline.invoke(req_auth).await.expect("filter recovers pre-handler auth error");
    assert_eq!(out_auth.status, 299);
    assert_eq!(out_auth.metadata.get("x-filtered-code").map(String::as_str), Some("AUTH_TOKEN_EXPIRED"));

    let bad_body_call = OperationCall {
        operation: String::from("POST /items"),
        payload: b"not-json".to_vec(),
        metadata: BTreeMap::new(),
    };
    let empty_headers = BTreeMap::new();
    let req_body = PipelineRequest::new(&ctx, &bad_body_call, &SlowOrNormalInvoker, &empty_headers, "POST", "/items");
    let out_body = pipeline.invoke(req_body).await.expect("filter recovers pre-handler validation error");
    assert_eq!(out_body.status, 299);
    assert_eq!(seen.lock().expect("seen lock").len(), 2);

    // An unrecovered post-auth pre-handler error runs error recoverers at most once.
    let calls = Arc::new(AtomicUsize::new(0));
    let mut noop_table_policy = RouteTable::new()
        .group("items", RoutePolicy::new().with_csrf(CsrfEnforcement::Disabled).with_body_schema(&BODY_SCHEMA))
        .route("/items", "items");
    let _ = &mut noop_table_policy;
    let mut unrecovered_pipeline = Pipeline::new()
        .with_route_table(noop_table_policy)
        .with_error_recoverer(Arc::new(NoopFilter { calls: Arc::clone(&calls) }));
    let req_once = PipelineRequest::new(&ctx, &bad_body_call, &SlowOrNormalInvoker, &empty_headers, "POST", "/items");
    assert!(unrecovered_pipeline.invoke(req_once).await.is_err());
    assert_eq!(calls.load(Ordering::Relaxed), 1, "post-auth pre-handler filter runs once");
}

#[test]
fn pagination_envelopes_render_canonical_json_and_headers() {
    let items = [10_u32, 20];
    let page = PageEnvelope::new(&items, 5, 0, 2).expect("valid page");
    let resp = page_response(&page, "[10,20]").expect("renders");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.metadata.get("x-total-count").map(String::as_str), Some("5"));
    assert_eq!(resp.metadata.get("x-page-offset").map(String::as_str), Some("0"));
    assert_eq!(resp.metadata.get("x-page-limit").map(String::as_str), Some("2"));
    let body = String::from_utf8(resp.payload).expect("utf8");
    assert_eq!(body, r#"{"items":[10,20],"meta":{"total":5,"offset":0,"limit":2,"has_more":true}}"#);

    let cursor = CursorEnvelope::new(&items, 2, Some("cur-2")).expect("cursor");
    let cresp = cursor_page_response(&cursor, "[10,20]").expect("renders");
    assert_eq!(cresp.metadata.get("x-next-cursor").map(String::as_str), Some("cur-2"));
    let cbody = String::from_utf8(cresp.payload).expect("utf8");
    assert_eq!(cbody, r#"{"items":[10,20],"meta":{"limit":2,"next_cursor":"cur-2","has_more":true}}"#);

    assert!(page_response(&page, r#"{"not":"array"}"#).is_err(), "non-array payload fails closed");
}

#[tokio::test]
async fn serverless_parity_enforces_admission_sanitization_access_log_and_correlation() {
    let sink = Arc::new(MemSink::default());
    let lines = Arc::clone(&sink.0);
    let exporter = Arc::new(VecSpanExporter::default());
    let recorded_spans = Arc::clone(&exporter.0);
    let mux = orion_facade::mux::ProtocolMux::new();
    let app = ServerlessApp::new(mux, Arc::new(SlowOrNormalInvoker), Arc::new(Pipeline::new))
        .with_access_log(sink, AccessLogMode::All)
        .with_span_exporter(exporter);

    let mut fail_req = ServerlessRequest::new("POST", "/fail?token=secret9");
    fail_req.headers.insert(String::from("x-request-id"), String::from("sls-err-1"));
    let err_res = app.handle(fail_req).await;
    assert_eq!(err_res.status, 422);
    assert_eq!(err_res.headers.get("x-request-id").map(String::as_str), Some("sls-err-1"));
    assert!(err_res.headers.contains_key("x-request-timestamp"));
    let fail_body = String::from_utf8(err_res.body).expect("utf8");
    assert!(fail_body.contains("\"request_id\":\"sls-err-1\""), "{fail_body}");
    assert!(fail_body.contains("\"timestamp_ms\":"), "{fail_body}");

    let mut hostile_req = ServerlessRequest::new("GET", "/ok");
    hostile_req.headers.insert(String::from("x-request-id"), String::from("sls-bidi"));
    hostile_req.headers.insert(String::from("x-evil"), String::from("a\u{202e}b"));
    let blocked_res = app.handle(hostile_req).await;
    assert_eq!(blocked_res.status, 422);
    let hostile_body = String::from_utf8(blocked_res.body).expect("utf8");
    assert!(hostile_body.contains("SEC_BIDI_FORBIDDEN"), "{hostile_body}");

    let limited = ServerlessApp::new(
        orion_facade::mux::ProtocolMux::new(),
        Arc::new(SlowOrNormalInvoker),
        Arc::new(Pipeline::new),
    )
    .with_admission(ConnectionAdmission::new(4, 0));
    let rejected = limited.handle(ServerlessRequest::new("GET", "/ok")).await;
    assert_eq!(rejected.status, 503);
    assert!(rejected.headers.contains_key("x-request-id"));

    let emitted = lines.lock().expect("lines lock");
    assert_eq!(emitted.len(), 2, "dispatched failure and pre-dispatch rejection both log: {emitted:?}");
    assert!(emitted[0].contains("request_id=sls-err-1"), "{}", emitted[0]);
    assert!(!emitted[0].contains("secret9"), "query redacted: {}", emitted[0]);
    assert!(emitted[1].contains("request_id=sls-bidi"), "{}", emitted[1]);
    assert_eq!(recorded_spans.lock().expect("spans").len(), 2, "both serverless paths finish a span");
}

fn free_addr() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    listener.local_addr().expect("addr")
}

#[test]
fn server_timeouts_and_admin_parity_enforced_over_real_tcp() {
    let sink = Arc::new(MemSink::default());
    let log_lines = Arc::clone(&sink.0);
    let exporter = Arc::new(VecSpanExporter::default());
    let exported_spans = Arc::clone(&exporter.0);
    let http_addr = free_addr();
    let admin_addr = free_addr();
    let cancel = orion_contracts::CancellationToken::new();
    let timeouts = ServerTimeouts {
        read_header_ms: 45,
        read_body_ms: 45,
        write_chunk_ms: 200,
        request_ms: 70,
        idle_keepalive_ms: 1_000,
        shutdown_drain_ms: 100,
        ..ServerTimeouts::default()
    };
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Tcp(http_addr))
        .with_admin_bind(admin_addr)
        .with_invoker(Arc::new(SlowOrNormalInvoker))
        .with_timeouts(timeouts)
        .with_access_log(sink, AccessLogMode::All)
        .with_span_exporter(exporter)
        .with_cancellation(cancel.clone())
        .build()
        .expect("build");

    let handle = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        rt.block_on(app.run())
    });

    let connect_ready = |target: SocketAddr| {
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        loop {
            if let Ok(sock) = TcpStream::connect(target) {
                return sock;
            }
            assert!(std::time::Instant::now() < deadline, "listener not ready on {target}");
            std::thread::sleep(Duration::from_millis(10));
        }
    };

    // 1. Stalled partial header times out at 45ms with 408 and correlation fields!
    let mut stalled = connect_ready(http_addr);
    stalled.set_read_timeout(Some(Duration::from_secs(2))).expect("timeout");
    stalled.write_all(b"GET /ok HTTP/1.1\r\nHost: localhost\r\n").expect("partial head");
    let mut out_408 = String::new();
    let _ = stalled.read_to_string(&mut out_408);
    assert!(out_408.starts_with("HTTP/1.1 408"), "stalled header must time out at 408: {out_408}");
    assert!(out_408.contains("\"request_id\":\""), "error envelope includes request_id: {out_408}");

    // 2. Slow handler times out at 70ms with 504!
    let mut slow = connect_ready(http_addr);
    slow.set_read_timeout(Some(Duration::from_secs(2))).expect("timeout");
    slow.write_all(b"GET /slow HTTP/1.1\r\nHost: localhost\r\nx-request-id: slow-70\r\nConnection: close\r\n\r\n").expect("slow req");
    let mut out_504 = String::new();
    let _ = slow.read_to_string(&mut out_504);
    assert!(out_504.starts_with("HTTP/1.1 504"), "slow handler must time out at 504: {out_504}");
    assert!(out_504.contains("x-request-id: slow-70"), "{out_504}");
    assert!(out_504.contains("\"request_id\":\"slow-70\""), "{out_504}");

    // 3. Admin listener sanitizes hostile headers (400) and logs + correlates valid probes!
    let mut admin_bad = connect_ready(admin_addr);
    admin_bad.set_read_timeout(Some(Duration::from_secs(2))).expect("timeout");
    admin_bad.write_all("GET /_live HTTP/1.1\r\nHost: localhost\r\nx-bad: a\u{202e}b\r\nConnection: close\r\n\r\n".as_bytes()).expect("bad admin");
    let mut out_admin_bad = String::new();
    let _ = admin_bad.read_to_string(&mut out_admin_bad);
    assert!(out_admin_bad.starts_with("HTTP/1.1 422"), "admin must sanitize hostile headers: {out_admin_bad}");
    assert!(out_admin_bad.contains("SEC_BIDI_FORBIDDEN"), "{out_admin_bad}");

    let mut admin_ok = connect_ready(admin_addr);
    admin_ok.set_read_timeout(Some(Duration::from_secs(2))).expect("timeout");
    admin_ok.write_all(b"GET /_live HTTP/1.1\r\nHost: localhost\r\nx-request-id: adm-1\r\nConnection: close\r\n\r\n").expect("ok admin");
    let mut out_admin_ok = String::new();
    let _ = admin_ok.read_to_string(&mut out_admin_ok);
    assert!(out_admin_ok.starts_with("HTTP/1.1 200"), "admin live ok: {out_admin_ok}");
    assert!(out_admin_ok.contains("x-request-id: adm-1"), "admin emits x-request-id: {out_admin_ok}");

    cancel.cancel();
    handle.join().expect("join").expect("clean stop");
    assert!(log_lines.lock().expect("logs").iter().any(|ln| ln.contains("request_id=adm-1") && ln.contains("span_id=")), "admin logs with trace/span through AccessLogRuntime");
    let spans = exported_spans.lock().expect("spans");
    assert!(spans.iter().any(|sp| sp.status == 200), "admin exports span for healthy probe");
    assert!(spans.iter().any(|sp| sp.status == 422), "admin exports span for rejected probe");
}

#[test]
fn durable_scope_capacity_is_caller_supplied() {
    let registry = orion_facade::ScopedProviderRegistry::new_with_capacity(1);
    registry.register(|_ctx| Arc::new(String::from("shared"))).expect("register factory");
    let ctx = CallContext::new(
        TenantScope::Global,
        CorrelationId::new(Uuid::from_bytes([3; 16])),
        orion_contracts::CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Authenticated,
    );
    let group_a = orion_facade::DurableScopeId::new("cap-alpha").expect("group a");
    let group_b = orion_facade::DurableScopeId::new("cap-beta").expect("group b");
    assert!(registry.get_durable::<String>(&group_a, &ctx).expect("first group").is_some(), "first group within chosen capacity");
    let rejected = registry.get_durable::<String>(&group_b, &ctx);
    assert!(rejected.is_err(), "second group exceeds the chosen capacity of one");
}
