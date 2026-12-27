use super::AppBuilder;
use orion_contracts::{
    AccessLogMode, BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, LogSink,
    OperationCall, OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency, TenantScope,
    Uuid,
};
use std::collections::BTreeMap;
use std::sync::Arc;

#[derive(Debug)]
struct Echo;

impl OperationInvoker for Echo {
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

#[derive(Debug, Default)]
struct VecSink;

impl LogSink for VecSink {
    fn emit(&self, _line: &str) {}
}

#[test]
fn builder_propagates_access_log_into_app() {
    let sink: Arc<dyn LogSink> = Arc::new(VecSink);
    let addr: std::net::SocketAddr = "127.0.0.1:0".parse().expect("loopback addr");
    let app = AppBuilder::default()
        .with_bind(crate::server_config::BindAddress::Tcp(addr))
        .with_invoker(Arc::new(Echo))
        .with_access_log_sampled(sink, AccessLogMode::All, 500)
        .build()
        .expect("build app with access log");
    assert!(app.access_log.is_some(), "builder access log reaches the built app");

    let bare = AppBuilder::default()
        .with_bind(crate::server_config::BindAddress::Tcp(addr))
        .with_invoker(Arc::new(Echo))
        .build()
        .expect("build app without access log");
    assert!(bare.access_log.is_none(), "access log stays off unless configured");
}

#[test]
fn shared_pre_rate_limit_survives_transport_family() {
    let addr: std::net::SocketAddr = "127.0.0.1:0".parse().expect("loopback addr");
    let app = AppBuilder::default()
        .with_bind(crate::server_config::BindAddress::Tcp(addr))
        .with_invoker(Arc::new(Echo))
        .with_transport_family(crate::transport_profile::TransportFamily::Rest)
        .with_shared_guards(
            crate::shared::SharedGuards::new()
                .with_pre_rate_limiter(orion_resilience::RateLimiter::new(1, 60_000)),
        )
        .build()
        .expect("build app with shared guards and family");
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(async {
            let ctx = CallContext::new(
                TenantScope::Global,
                CorrelationId::new(Uuid::from_bytes([7; 16])),
                CancellationToken::new(),
                ReadConsistency::Primary,
                ProjectionRole::Authenticated,
            );
            let call = OperationCall {
                operation: "GET /x".to_owned(),
                payload: Vec::new(),
                metadata: BTreeMap::new(),
            };
            let empty = BTreeMap::new();
            let mut first = (app.factory)();
            let first_out = first
                .invoke(crate::PipelineRequest::new(&ctx, &call, &Echo, &empty, "GET", "/x"))
                .await
                .expect("first request passes the shared limiter");
            assert_eq!(first_out.status, 200, "first request served");
            let mut second = (app.factory)();
            let limited = second
                .invoke(crate::PipelineRequest::new(&ctx, &call, &Echo, &empty, "GET", "/x"))
                .await
                .expect("second request is a terminal 429 output");
            assert_eq!(limited.status, 429, "shared limiter survives the family profile");
            assert_eq!(
                limited.metadata.get("Retry-After").map(String::as_str),
                Some("60"),
                "exact retry-after from the shared limiter window"
            );
        });
}

#[test]
fn slow_threshold_escalates_info_to_warn_with_slow_field() {
    use std::sync::Mutex;

    struct Collect(Arc<Mutex<Vec<String>>>);
    impl LogSink for Collect {
        fn emit(&self, line: &str) {
            self.0.lock().expect("lock").push(line.to_owned());
        }
    }

    let lines = Arc::new(Mutex::new(Vec::new()));
    let runtime = crate::access_log::AccessLogRuntime::new(Arc::new(Collect(Arc::clone(&lines))), AccessLogMode::All, 1_000)
        .with_slow_thresholds(Some(500), Some(3_000));
    let mut cap = crate::access_log::LogCapture {
        method: String::from("GET"),
        path: String::from("/orders"),
        request_id: String::from("r1"),
        trace_id: String::new(),
        span_id: String::new(),
        request_body_bytes: 0,
        subject: None,
        is_sse: false,
    };
    runtime.maybe_emit(&cap, 200, 600, 0, None);
    runtime.maybe_emit(&cap, 200, 100, 0, None);
    cap.is_sse = true;
    runtime.maybe_emit(&cap, 200, 600, 0, None);
    runtime.maybe_emit(&cap, 200, 3_000, 0, None);
    let recorded = lines.lock().expect("lock");
    assert_eq!(recorded.len(), 4, "{recorded:?}");
    assert!(recorded[0].contains("level=warn") && recorded[0].contains("slow=true"), "over threshold: {}", recorded[0]);
    assert!(recorded[1].contains("level=info") && !recorded[1].contains("slow=true"), "under threshold: {}", recorded[1]);
    assert!(recorded[2].contains("level=info") && !recorded[2].contains("slow=true"), "sse under own threshold: {}", recorded[2]);
    assert!(recorded[3].contains("level=warn") && recorded[3].contains("slow=true"), "sse at threshold: {}", recorded[3]);
}

#[test]
fn builder_slow_threshold_applies_regardless_of_order() {
    use std::sync::Mutex;

    struct Collect(Arc<Mutex<Vec<String>>>);
    impl LogSink for Collect {
        fn emit(&self, line: &str) {
            self.0.lock().expect("lock").push(line.to_owned());
        }
    }

    let lines = Arc::new(Mutex::new(Vec::new()));
    let builder = AppBuilder::new()
        .with_access_log_slow_threshold_ms(5)
        .with_access_log(Arc::new(Collect(Arc::clone(&lines))), AccessLogMode::All);
    let runtime = builder.access_log.expect("access_log configured");
    let cap = crate::access_log::LogCapture {
        method: String::from("GET"),
        path: String::from("/orders"),
        request_id: String::from("r1"),
        trace_id: String::new(),
        span_id: String::new(),
        request_body_bytes: 0,
        subject: None,
        is_sse: false,
    };
    runtime.maybe_emit(&cap, 200, 10, 0, None);
    let recorded = lines.lock().expect("lock");
    assert_eq!(recorded.len(), 1, "{recorded:?}");
    assert!(recorded[0].contains("slow=true") && recorded[0].contains("level=warn"), "builder slow: {}", recorded[0]);
}

#[test]
fn redirect_responses_use_configured_redirect_log_level() {
    use std::sync::Mutex;

    struct Collect(Arc<Mutex<Vec<String>>>);
    impl LogSink for Collect {
        fn emit(&self, line: &str) {
            self.0.lock().expect("log lock").push(line.to_owned());
        }
    }

    let lines = Arc::new(Mutex::new(Vec::new()));
    let sink: Arc<dyn LogSink> = Arc::new(Collect(Arc::clone(&lines)));
    let cap = crate::access_log::LogCapture {
        method: String::from("GET"),
        path: String::from("/old"),
        request_id: String::from("r1"),
        trace_id: String::new(),
        span_id: String::new(),
        request_body_bytes: 0,
        subject: None,
        is_sse: false,
    };
    crate::access_log::AccessLogRuntime::new(Arc::clone(&sink), AccessLogMode::All, 1_000)
        .maybe_emit(&cap, 302, 1, 0, None);
    crate::access_log::AccessLogRuntime::new(sink, AccessLogMode::All, 1_000)
        .with_redirect_level(crate::access_log::RedirectLogLevel::Warn)
        .maybe_emit(&cap, 302, 1, 0, None);
    let recorded = lines.lock().expect("log lock");
    assert!(recorded[0].contains("level=info ") && recorded[1].contains("level=warn "));
}

#[test]
fn builder_redirect_table_reaches_route_policies() {
    let mut table = orion_transport_rest::redirect::RedirectTable::new();
    table
        .insert("/old", orion_transport_rest::redirect::RedirectStatus::TemporaryRedirect, "/new")
        .expect("rule");
    let app = AppBuilder::default()
        .with_mode(crate::server_config::StartMode::Embedded)
        .with_invoker(Arc::new(Echo))
        .with_redirects(table)
        .build()
        .expect("app builds");
    let policies = app.route_policies();
    assert!(
        policies.redirects.rule_for("/old").is_some(),
        "builder redirect table must survive into route_policies()"
    );
    assert_eq!(
        policies.redirects.response_for_method("/old", "GET").map(|reply| reply.0),
        Some(307)
    );
    assert!(
        policies.redirects.response_for_method("/old", "POST").is_none(),
        "unrestricted rules keep the table default method policy (GET/HEAD)"
    );
}

#[test]
fn explicit_transport_profile_and_admin_cap_reach_app() {
    let addr: std::net::SocketAddr = "127.0.0.1:0".parse().expect("loopback addr");
    let profile = crate::transport_profile::TransportProfile::for_family(crate::transport_profile::TransportFamily::Rest).with_rate_limit(1);
    let app = AppBuilder::default()
        .with_bind(crate::server_config::BindAddress::Tcp(addr))
        .with_invoker(Arc::new(Echo))
        .with_transport_profile(profile)
        .with_admin_max_connections(7)
        .with_admin_max_body_bytes(1234)
        .build()
        .expect("build app with explicit profile");
    assert_eq!(app.admin_max_connections, 7, "admin cap reaches app");
    assert_eq!(app.admin_max_body_bytes, 1234, "admin body cap reaches app");
    tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime").block_on(async {
        let ctx = CallContext::new(TenantScope::Global, CorrelationId::new(Uuid::from_bytes([9; 16])), CancellationToken::new(), ReadConsistency::Primary, ProjectionRole::Authenticated);
        let call = OperationCall { operation: "GET /x".to_owned(), payload: Vec::new(), metadata: BTreeMap::new() };
        let empty = BTreeMap::new();
        let mut first = (app.factory)();
        assert_eq!(first.invoke(crate::PipelineRequest::new(&ctx, &call, &Echo, &empty, "GET", "/x")).await.expect("first passes").status, 200, "first request passes profile limiter");
        let mut second = (app.factory)();
        assert_eq!(second.invoke(crate::PipelineRequest::new(&ctx, &call, &Echo, &empty, "GET", "/x")).await.expect("second limited").status, 429, "caller-chosen profile rate reaches shared guards");
    });
    let bare = AppBuilder::default().with_bind(crate::server_config::BindAddress::Tcp(addr)).with_invoker(Arc::new(Echo)).build().expect("build bare app");
    assert_eq!(bare.admin_max_connections, 0, "admin cap defaults to unset (64 at serve time)");
}

#[test]
fn page_params_limits_are_caller_supplied() {
    let call = OperationCall { operation: String::from("GET /items"), payload: Vec::new(), metadata: BTreeMap::from([(String::from("limit"), String::from("150"))]) };
    assert!(crate::PageParams::extract_with_limits(&call, 100, 20).is_err(), "150 over the chosen cap of 100");
    let page = crate::PageParams::extract_with_limits(&call, 200, 20).expect("150 within the chosen cap");
    assert_eq!(page.limit, 150);
}
