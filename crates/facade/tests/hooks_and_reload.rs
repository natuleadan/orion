//! Integration tests for rich lifecycle hook events and live 7-key config reload.

use std::collections::BTreeMap;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::io::{Read as _, Write as _};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, DomainError, LogLevel, LogSink, OperationCall,
    OperationInvoker, OperationOutput,
};
use orion_facade::http_server::serve_http;
use orion_facade::mux::{HttpProtocolAdapter, MatchPriority, ProtocolMux};
use orion_facade::pipeline::Pipeline;
use orion_facade::route_policies::{CsrfEnforcement, RoutePolicies, RoutePolicy, RouteTable};
use orion_facade::serverless::{ServerlessApp, ServerlessRequest};
use orion_facade::{
    AppBuilder, AppLogger, BindAddress, ConnectionAdmission, FlagGateGuard, HookEvent,
    OperationalConfig, StartMode,
};
use orion_runtime::{DynamicModuleLoader, HookRegistry, LifecycleEvent, ModuleGraph};

#[derive(Debug, Default)]
struct TestLogSink {
    lines: Arc<Mutex<Vec<String>>>,
}

impl LogSink for TestLogSink {
    fn emit(&self, line: &str) {
        self.lines.lock().expect("lines lock").push(String::from(line));
    }
}

#[derive(Debug)]
struct StaticHandler;

impl OperationInvoker for StaticHandler {
    fn invoke<'a>(
        &'a self,
        ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        let mut metadata = BTreeMap::new();
        metadata.insert(
            String::from("x-observed-tenant"),
            String::from(if matches!(ctx.tenant(), orion_contracts::TenantScope::Global) {
                "global"
            } else {
                "scoped"
            }),
        );
        Box::pin(async move {
            assert!(!call.operation.contains("panic"), "simulated handler panic");
            Ok(OperationOutput { status: 200, payload: b"ok".to_vec(), metadata })
        })
    }
}

#[derive(Debug)]
struct HealthAdapter;

impl HttpProtocolAdapter for HealthAdapter {
    fn name(&self) -> &'static str {
        "hook-test"
    }
    fn matches_http(&self, _method: &str, _path: &str, _upgrade: Option<&str>) -> MatchPriority {
        MatchPriority::NoMatch
    }
    fn routes_metadata(&self) -> &'static [(&'static str, &'static str)] {
        &[("GET", "/gated"), ("GET", "/panic")]
    }
}

fn free_addr() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    listener.local_addr().expect("addr")
}

fn record_all_hooks(events: &Arc<Mutex<Vec<HookEvent>>>) -> HookRegistry {
    let mut registry = HookRegistry::new();
    for hook in [
        LifecycleEvent::ModuleLoaded,
        LifecycleEvent::ModuleUnloaded,
        LifecycleEvent::RequestOpened,
        LifecycleEvent::RequestFaulted,
        LifecycleEvent::RequestClosed,
        LifecycleEvent::PreShutdown,
    ] {
        let sink = Arc::clone(events);
        registry.subscribe_event("recorder", hook, move |event| {
            sink.lock().expect("events lock").push(event.clone());
        });
    }
    registry
}

#[test]
fn hook_events_carry_payloads_across_module_serverless_rejection_panic_and_shutdown() {
    let mut graph = ModuleGraph::new();
    graph.declare_deferred("payments", vec![]);
    let mut loader = DynamicModuleLoader::new(graph);

    let events: Arc<Mutex<Vec<HookEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let registry = record_all_hooks(&events);

    assert!(loader.load_once("payments", &registry).expect("load"));
    assert!(loader.unload_once("payments", &registry));

    let hooks = Arc::new(registry);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("rt");

    rt.block_on(async {
        let app = ServerlessApp::new(ProtocolMux::new(), Arc::new(StaticHandler), Arc::new(Pipeline::new))
            .with_hooks(Arc::clone(&hooks));
        let mut req = ServerlessRequest::new("GET", "/ping");
        req.headers.insert(String::from("x-request-id"), String::from("sls-42"));
        let res = app.handle(req).await;
        assert_eq!(res.status, 200);

        let mut bad_req = ServerlessRequest::new("GET", "/bad");
        bad_req.headers.insert(String::from("x-request-id"), String::from("sls-bad"));
        bad_req.headers.insert(String::from("x-evil"), String::from("a\u{202e}b"));
        let rejected_res = app.handle(bad_req).await;
        assert_eq!(rejected_res.status, 422);
    });

    let addr = free_addr();
    let cancel = CancellationToken::new();
    let server_cancel = cancel.clone();
    let server_hooks = Arc::clone(&hooks);
    let admission = ConnectionAdmission::new(4, 1);
    let server = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        rt.block_on(serve_http(
            addr,
            Arc::new(ProtocolMux::new()),
            Arc::new(StaticHandler),
            Arc::new(Pipeline::new),
            Some(admission),
            RoutePolicies::default(),
            server_cancel,
            Some(server_hooks),
        ))
    });

    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    loop {
        if let Ok(mut sock) = TcpStream::connect(addr) {
            let _ = sock.write_all(
                b"GET /panic HTTP/1.1\r\nHost: localhost\r\nx-request-id: tcp-panic\r\nConnection: close\r\n\r\n",
            );
            let mut out = String::new();
            let _ = sock.read_to_string(&mut out);
            assert!(out.starts_with("HTTP/1.1 500"), "panic returns 500: {out}");
            break;
        }
        assert!(std::time::Instant::now() < deadline, "server did not listen");
        std::thread::sleep(Duration::from_millis(10));
    }
    let bad_tcp = send_http(addr, "GET /ping HTTP/1.1\r\nHost: localhost\r\nx-request-id: tcp-pre\r\nx-bad: a\u{202e}b\r\nConnection: close\r\n\r\n");
    assert!(bad_tcp.starts_with("HTTP/1.1 422"), "pre-dispatch rejection returns 422: {bad_tcp}");
    cancel.cancel();
    server.join().expect("join").expect("clean server exit");

    let recorded = events.lock().expect("events lock");
    assert!(recorded.iter().any(|ev| *ev.hook() == LifecycleEvent::ModuleLoaded && ev.module() == Some("payments")));
    assert!(recorded.iter().any(|ev| *ev.hook() == LifecycleEvent::ModuleUnloaded && ev.module() == Some("payments")));
    assert!(recorded.iter().any(|ev| *ev.hook() == LifecycleEvent::RequestOpened && ev.request_id() == Some("sls-42")));
    assert!(recorded.iter().any(|ev| *ev.hook() == LifecycleEvent::RequestFaulted && ev.request_id() == Some("sls-bad") && ev.status_code() == Some(422)));
    assert!(recorded.iter().any(|ev| *ev.hook() == LifecycleEvent::RequestFaulted && ev.request_id() == Some("tcp-panic") && ev.status_code() == Some(500) && ev.error_code() == Some("PIPELINE_PANIC")));
    assert!(recorded.iter().any(|ev| *ev.hook() == LifecycleEvent::RequestFaulted && ev.request_id() == Some("tcp-pre") && ev.status_code() == Some(422)));
    assert!(recorded.iter().any(|ev| *ev.hook() == LifecycleEvent::RequestClosed && ev.request_id() == Some("tcp-pre")));
    assert!(recorded.iter().any(|ev| *ev.hook() == LifecycleEvent::RequestClosed && ev.request_id() == Some("tcp-panic")));
    assert!(recorded.iter().any(|ev| *ev.hook() == LifecycleEvent::PreShutdown && ev.signal() == Some("cancellation")));
}

fn send_http(addr: SocketAddr, req: &str) -> String {
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    loop {
        match TcpStream::connect(addr) {
            Ok(mut sock) => {
                sock.set_read_timeout(Some(Duration::from_secs(2))).expect("timeout");
                sock.write_all(req.as_bytes()).expect("write");
                let mut resp = String::new();
                let _ = sock.read_to_string(&mut resp);
                return resp;
            }
            Err(_) if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(err) => panic!("connect failed: {err}"),
        }
    }
}

#[test]
fn live_config_reload_updates_all_seven_operational_keys_without_restart() {
    let initial = OperationalConfig::try_new(
        10,
        5,
        2,
        vec![],
        vec![String::from("https://old.example")],
        vec![],
        String::from("info"),
    )
    .expect("initial config");
    let gate = Arc::new(FlagGateGuard::new(initial));
    let sink = Arc::new(TestLogSink::default());
    let log_lines = Arc::clone(&sink.lines);
    let logger = AppLogger::new(sink, LogLevel::Info);

    let mut gated_policy = RoutePolicy::new().with_csrf(CsrfEnforcement::Disabled);
    gated_policy.flag_gate = Some(String::from("beta"));
    let policy_table = RouteTable::new()
        .group("gated_group", gated_policy)
        .route("/gated", "gated_group");

    let mut mux = ProtocolMux::new();
    mux.register_http(Box::new(HealthAdapter));
    let cancel = CancellationToken::new();
    let addr = free_addr();
    let logger_for_test = logger.clone();
    let admission = ConnectionAdmission::new(10, 5);
    let admission_probe = admission.clone();
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Tcp(addr))
        .with_mux(mux)
        .with_invoker(Arc::new(StaticHandler))
        .with_pipeline_factory(Arc::new(move || Pipeline::new().with_route_table(policy_table.clone())))
        .with_admission(admission)
        .with_live_config(Arc::clone(&gate))
        .with_app_logger(logger)
        .with_cancellation(cancel.clone())
        .build()
        .expect("build app");

    let handle = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        rt.block_on(app.run())
    });

    let res1 = send_http(addr, "GET /gated HTTP/1.1\r\nHost: localhost\r\nOrigin: https://old.example\r\nx-forwarded-for: 203.0.113.9\r\nConnection: close\r\n\r\n");
    assert!(res1.starts_with("HTTP/1.1 200"), "enabled initially: {res1}");
    logger_for_test.debug("dropped-debug", &[]);
    assert!(log_lines.lock().expect("lines").is_empty(), "info drops debug");

    let res2 = send_http(addr, "GET /ok HTTP/1.1\r\nHost: localhost\r\nOrigin: https://old.example\r\nx-forwarded-for: 203.0.113.9\r\nConnection: close\r\n\r\n");
    assert!(res2.starts_with("HTTP/1.1 200"), "second permit consumed on peer bucket: {res2}");
    let res3 = send_http(addr, "GET /ok HTTP/1.1\r\nHost: localhost\r\nOrigin: https://old.example\r\nx-forwarded-for: 203.0.113.9\r\nConnection: close\r\n\r\n");
    assert!(res3.starts_with("HTTP/1.1 429"), "initial limit 2 saturates and untrusted XFF is ignored: {res3}");

    let updated = OperationalConfig::try_new(
        20,
        8,
        3,
        vec![String::from("beta")],
        vec![String::from("https://new.example")],
        vec![String::from("127.0.0.0/8")],
        String::from("debug"),
    )
    .expect("updated config");
    gate.reload(updated).expect("reload applied");
    assert_eq!(admission_probe.max_connections(), 20, "max_connections updated live");
    assert_eq!(admission_probe.max_concurrent_requests(), 8, "max_concurrent_requests updated live");

    logger_for_test.debug("admitted-debug", &[]);
    assert_eq!(log_lines.lock().expect("lines").len(), 1, "reloaded debug log level admits debug");

    let gated_after = send_http(addr, "GET /gated HTTP/1.1\r\nHost: localhost\r\nOrigin: https://new.example\r\nConnection: close\r\n\r\n");
    assert!(gated_after.starts_with("HTTP/1.1 404"), "disabled_features reloaded to 404: {gated_after}");

    let cors_rejected = send_http(addr, "GET /ok HTTP/1.1\r\nHost: localhost\r\nOrigin: https://old.example\r\nConnection: close\r\n\r\n");
    assert!(cors_rejected.starts_with("HTTP/1.1 403"), "old origin rejected after cors_origins reload: {cors_rejected}");
    let ok_expanded = send_http(addr, "GET /ok HTTP/1.1\r\nHost: localhost\r\nOrigin: https://new.example\r\nConnection: close\r\n\r\n");
    assert!(ok_expanded.starts_with("HTTP/1.1 200"), "reloaded limit 3 admits 3rd request on peer bucket: {ok_expanded}");
    let limited_again = send_http(addr, "GET /ok HTTP/1.1\r\nHost: localhost\r\nOrigin: https://new.example\r\nConnection: close\r\n\r\n");
    assert!(limited_again.starts_with("HTTP/1.1 429"), "peer bucket re-saturates at new limit 3: {limited_again}");
    let trusted_after = send_http(addr, "GET /ok HTTP/1.1\r\nHost: localhost\r\nOrigin: https://new.example\r\nx-forwarded-for: 203.0.113.9\r\nConnection: close\r\n\r\n");
    assert!(trusted_after.starts_with("HTTP/1.1 200"), "trusted_proxies reloaded live routes client ip to fresh bucket: {trusted_after}");

    cancel.cancel();
    handle.join().expect("join").expect("clean app shutdown");
}

