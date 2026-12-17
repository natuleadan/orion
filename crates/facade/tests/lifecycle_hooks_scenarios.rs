//! Emits request lifecycle hooks around application startup and shutdown.
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use orion_contracts::{
    BoxFuture, CallContext, DomainError, ErrorKind, OperationCall, OperationInvoker, OperationOutput,
};
use orion_facade::{AppBuilder, BindAddress, StartMode};
use orion_runtime::{
    ALL_HOOKS, HookRegistry, LifecycleEvent, PRE_READY_STARTUP_HOOKS, SHUTDOWN_HOOKS,
};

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

fn recording_registry() -> (Arc<HookRegistry>, Arc<Mutex<Vec<LifecycleEvent>>>) {
    let mut registry = HookRegistry::new();
    let seen = Arc::new(Mutex::new(Vec::new()));
    for hook in ALL_HOOKS {
        let seen = Arc::clone(&seen);
        registry.subscribe("lifecycle", hook, move |fired| {
            seen.lock().expect("hook mutex").push(fired);
        });
    }
    (Arc::new(registry), seen)
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
}

struct FailingAdapter;

impl orion_facade::HttpProtocolAdapter for FailingAdapter {
    fn name(&self) -> &'static str { "failing" }
    fn matches_http(&self, method: &str, path: &str, _upgrade: Option<&str>) -> orion_facade::MatchPriority {
        if method == "GET" && path == "/boom" { orion_facade::MatchPriority::Dedicated }
        else { orion_facade::MatchPriority::NoMatch }
    }
    fn handle_http(
        &self,
        _method: &str,
        _path: &str,
        _body: &[u8],
        _headers: &std::collections::BTreeMap<String, String>,
        _invoker: Option<&dyn orion_contracts::OperationInvoker>,
    ) -> Option<Result<orion_facade::HttpAdapterResponse, orion_contracts::DomainError>> {
        Some(Err(orion_contracts::DomainError::new(
            orion_contracts::ErrorKind::Internal, "TEST_FAILURE", "boom",
        )))
    }
}


#[test]
fn serve_without_bind_emits_eight_hooks_and_never_listener_ready() {
    let (hooks, seen) = recording_registry();
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Udp("127.0.0.1:0".parse().expect("addr")))
        .with_invoker(Arc::new(EchoInvoker))
        .with_hooks(hooks)
        .build()
        .expect("build");
    let err = runtime().block_on(app.run()).expect_err("missing h3 tls or unsupported bind");
    #[cfg(feature = "http3")]
    {
        assert_eq!(err.code(), "H3_TLS_REQUIRED");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }
    #[cfg(not(feature = "http3"))]
    {
        assert_eq!(err.code(), "APP_UNSUPPORTED_BIND");
        assert_eq!(err.kind(), ErrorKind::Unavailable);
    }

    let expected: Vec<LifecycleEvent> = PRE_READY_STARTUP_HOOKS
        .iter()
        .chain(SHUTDOWN_HOOKS.iter())
        .cloned()
        .collect();
    let seen = seen.lock().expect("hook mutex");
    assert_eq!(*seen, expected);
    assert!(!seen.contains(&LifecycleEvent::ListenerReady), "no ready without a bound listener");
}

#[test]
fn all_mode_with_precancelled_token_emits_the_same_eight_hooks() {
    let (hooks, seen) = recording_registry();
    let cancellation = orion_contracts::CancellationToken::new();
    cancellation.cancel();
    let app = AppBuilder::new()
        .with_mode(StartMode::All)
        .with_bind(BindAddress::Udp("127.0.0.1:0".parse().expect("addr")))
        .with_invoker(Arc::new(EchoInvoker))
        .with_cancellation(cancellation)
        .with_hooks(hooks)
        .build()
        .expect("build");
    let _ = runtime().block_on(app.run());

    let expected: Vec<LifecycleEvent> = PRE_READY_STARTUP_HOOKS
        .iter()
        .chain(SHUTDOWN_HOOKS.iter())
        .cloned()
        .collect();
    assert_eq!(*seen.lock().expect("hook mutex"), expected);
}

#[tokio::test]
async fn request_hooks_fire_on_success_and_error_paths() {
    use orion_contracts::CancellationToken;
    use orion_facade::{
        HttpRequest, ProtocolMux, RoutePolicies, TestHarness, dispatch_with_hooks,
    };
    use orion_runtime::LifecycleEvent;

    let (hooks, seen) = recording_registry();
    let request = HttpRequest {
        method: String::from("GET"),
        path: String::from("/_ready"),
        headers: std::collections::BTreeMap::new(),
        body: Vec::new(),
        is_http2: false,
    };
    let addr: std::net::SocketAddr = "127.0.0.1:0".parse().expect("addr");
    let output = dispatch_with_hooks(
        &ProtocolMux::new(),
        &EchoInvoker,
        &orion_facade::Pipeline::new,
        &request,
        addr,
        &RoutePolicies::default(),
        &CancellationToken::new(),
        Some(std::sync::Arc::clone(&hooks)),
    )
    .await
    .expect("ready probe");
    assert_eq!(output.0, 200);

    let mut failing_mux = ProtocolMux::new();
    failing_mux.register_http(Box::new(FailingAdapter));
    let mut hostile = request;
    hostile.path = String::from("/boom");
    let error = dispatch_with_hooks(
        &failing_mux,
        &EchoInvoker,
        &orion_facade::Pipeline::new,
        &hostile,
        addr,
        &RoutePolicies::default(),
        &CancellationToken::new(),
        Some(std::sync::Arc::clone(&hooks)),
    )
    .await;
    assert!(error.is_err(), "rapid reset must fail the dispatch");

    let fired = seen.lock().expect("hook mutex").clone();
    for hook in [
        LifecycleEvent::RequestOpened,
        LifecycleEvent::RequestClosed,
        LifecycleEvent::RequestFaulted,
    ] {
        assert!(fired.contains(&hook), "missing {hook:?}");
    }

    let mut harness = TestHarness::new();
    harness.spawn_tracked(async {});
    harness.shutdown().await;
}

async fn send(addr: std::net::SocketAddr, host: &str) -> Vec<u8> {
    let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let request = format!("GET /_ready HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.expect("write");
    let mut buf = vec![0_u8; 2048];
    let read = tokio::time::timeout(std::time::Duration::from_secs(2), stream.read(&mut buf))
        .await
        .expect("timeout")
        .expect("read");
    buf.truncate(read);
    buf
}


#[tokio::test]
async fn production_listener_emits_request_hooks() {
    let (hooks, seen) = recording_registry();
    let addr: std::net::SocketAddr = std::net::TcpListener::bind("127.0.0.1:0")
        .expect("ephemeral")
        .local_addr()
        .expect("addr");
    let cancellation = orion_contracts::CancellationToken::new();
    let app = orion_facade::AppBuilder::new()
        .with_mode(orion_facade::StartMode::Serve)
        .with_bind(orion_facade::BindAddress::Tcp(addr))
        .with_invoker(Arc::new(EchoInvoker))
        .with_https_redirect()
        .with_hooks(hooks)
        .with_cancellation(cancellation.clone())
        .build()
        .expect("build");
    let server = tokio::spawn(async move { app.run().await });
    for _ in 0..100 {
        if seen.lock().expect("hook mutex").contains(&orion_runtime::LifecycleEvent::ListenerReady) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }

    let ok = send(addr, "localhost").await;
    assert!(!ok.is_empty(), "listener must answer");
    let bad = send(addr, "bad/host").await;
    assert!(
        String::from_utf8_lossy(&bad).contains("HTTP/1.1 400"),
        "hostile host must be rejected"
    );
    cancellation.cancel();
    let _ = server.await;

    let fired = seen.lock().expect("hook mutex").clone();
    for hook in [
        orion_runtime::LifecycleEvent::RequestOpened,
        orion_runtime::LifecycleEvent::RequestClosed,
        orion_runtime::LifecycleEvent::RequestFaulted,
    ] {
        assert!(fired.contains(&hook), "production listener missing {hook:?}");
    }
}

#[test]
fn embedded_shutdown_isolates_panicking_observer_and_stores_report() {
    let mut registry = HookRegistry::new();
    let after_seen = Arc::new(Mutex::new(Vec::new()));
    let after_recorder = Arc::clone(&after_seen);
    registry.subscribe("after-recorder", LifecycleEvent::ShutdownComplete, move |_hook| {
        after_recorder.lock().expect("hook mutex").push("after");
    });
    registry.subscribe("destroy-panic", LifecycleEvent::ModuleTeardown, |_hook| {
        panic!("destroy observer failed");
    });
    let hooks = Arc::new(registry);
    let app = AppBuilder::new()
        .with_mode(StartMode::Embedded)
        .with_invoker(Arc::new(EchoInvoker))
        .with_hooks(Arc::clone(&hooks))
        .build()
        .expect("build");
    runtime().block_on(app.run()).expect("isolated shutdown completes the run");
    assert_eq!(
        after_seen.lock().expect("hook mutex").as_slice(),
        ["after"],
        "later shutdown hooks ran despite the panic"
    );
    let report = hooks.last_shutdown_report().expect("shutdown report stored");
    assert!(
        report.failures().iter().any(|failure| {
            failure.hook == LifecycleEvent::ModuleTeardown
                && failure.fault == orion_runtime::HookFault::Panic
        }),
        "panic recorded as a contained fault: {:?}",
        report.failures()
    );
}

#[tokio::test]
async fn listener_ready_fires_once_after_bind_in_startup_order() {
    let (hooks, seen) = recording_registry();
    let addr: std::net::SocketAddr = std::net::TcpListener::bind("127.0.0.1:0")
        .expect("ephemeral")
        .local_addr()
        .expect("addr");
    let cancellation = orion_contracts::CancellationToken::new();
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Tcp(addr))
        .with_invoker(Arc::new(EchoInvoker))
        .with_hooks(hooks)
        .with_cancellation(cancellation.clone())
        .build()
        .expect("build");
    let server = tokio::spawn(async move { app.run().await });
    let mut ready = false;
    for _ in 0..100 {
        if seen.lock().expect("hook mutex").contains(&LifecycleEvent::ListenerReady) {
            ready = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(ready, "server-ready fired after the listener bound");
    let probe = send(addr, "localhost").await;
    assert!(!probe.is_empty(), "listener answers after ready");
    cancellation.cancel();
    server.await.expect("server task").expect("run completes");

    let seen = seen.lock().expect("hook mutex").clone();
    let position = |hook: LifecycleEvent| {
        seen.iter().position(|candidate| *candidate == hook).expect("hook recorded")
    };
    assert!(position(LifecycleEvent::ModuleConfigured) < position(LifecycleEvent::ModulesAsyncInitialized));
    assert!(position(LifecycleEvent::ModulesAsyncInitialized) < position(LifecycleEvent::ModuleInitialized));
    assert!(position(LifecycleEvent::ModuleInitialized) < position(LifecycleEvent::ApplicationBooted));
    assert!(position(LifecycleEvent::ApplicationBooted) < position(LifecycleEvent::ListenerReady));
    assert_eq!(
        seen.iter().filter(|hook| **hook == LifecycleEvent::ListenerReady).count(),
        1,
        "server-ready fired exactly once"
    );
    assert_eq!(
        seen.iter().filter(|hook| **hook == LifecycleEvent::PreShutdown).count(),
        1,
        "before-shutdown fired exactly once"
    );
    assert!(position(LifecycleEvent::PreShutdown) < position(LifecycleEvent::ModuleTeardown));
}

#[derive(Debug)]
struct SlowDrainAdapter;

impl orion_facade::StreamProtocolAdapter for SlowDrainAdapter {
    fn name(&self) -> &'static str {
        "slow-drain"
    }
    fn sniff(&self, _prefix: &[u8]) -> orion_facade::SniffDecision {
        orion_facade::SniffDecision::NoMatch
    }
    fn drain(&self, _timeout_ms: u64) -> BoxFuture<'_, ()> {
        Box::pin(async {
            tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        })
    }
}

#[tokio::test]
async fn pre_shutdown_fires_before_drain_completes() {
    let (hooks, seen) = recording_registry();
    let addr: std::net::SocketAddr = std::net::TcpListener::bind("127.0.0.1:0")
        .expect("ephemeral")
        .local_addr()
        .expect("addr");
    let mut mux = orion_facade::ProtocolMux::new();
    mux.register_stream(Box::new(SlowDrainAdapter));
    let cancellation = orion_contracts::CancellationToken::new();
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Tcp(addr))
        .with_mux(mux)
        .with_invoker(Arc::new(EchoInvoker))
        .with_hooks(hooks)
        .with_cancellation(cancellation.clone())
        .build()
        .expect("build");
    let server = tokio::spawn(async move { app.run().await });
    for _ in 0..100 {
        if seen.lock().expect("hook mutex").contains(&LifecycleEvent::ListenerReady) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    cancellation.cancel();

    let mut before_seen_while_draining = false;
    for _ in 0..25 {
        if seen.lock().expect("hook mutex").contains(&LifecycleEvent::PreShutdown) {
            before_seen_while_draining = !server.is_finished();
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(
        before_seen_while_draining,
        "before-shutdown fired while the serving task was still draining"
    );
    server.await.expect("server task").expect("run completes");
}

#[tokio::test]
async fn panicking_ready_observer_does_not_abort_serving_startup() {
    let mut registry = HookRegistry::new();
    registry.subscribe("ready-panic", LifecycleEvent::ListenerReady, |_hook| {
        panic!("ready observer failed");
    });
    let hooks = Arc::new(registry);
    let addr: std::net::SocketAddr = std::net::TcpListener::bind("127.0.0.1:0")
        .expect("ephemeral")
        .local_addr()
        .expect("addr");
    let cancellation = orion_contracts::CancellationToken::new();
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Tcp(addr))
        .with_invoker(Arc::new(EchoInvoker))
        .with_hooks(Arc::clone(&hooks))
        .with_cancellation(cancellation.clone())
        .build()
        .expect("build");
    let server = tokio::spawn(async move { app.run().await });
    let mut answered = false;
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            answered = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(answered, "listener accepts despite the panicking ready observer");
    cancellation.cancel();
    server.await.expect("server task").expect("run completes");
    let report = hooks.last_shutdown_report().expect("contained fault recorded");
    assert!(
        report.failures().iter().any(|failure| {
            failure.hook == LifecycleEvent::ListenerReady
                && failure.fault == orion_runtime::HookFault::Panic
        }),
        "ready panic recorded as contained fault: {:?}",
        report.failures()
    );
}

#[tokio::test]
async fn panicking_pre_shutdown_observer_still_drains_and_completes() {
    let mut registry = HookRegistry::new();
    let ready_seen = Arc::new(Mutex::new(Vec::new()));
    let ready_recorder = Arc::clone(&ready_seen);
    registry.subscribe("ready-recorder", LifecycleEvent::ListenerReady, move |hook| {
        ready_recorder.lock().expect("hook mutex").push(hook);
    });
    registry.subscribe("before-panic", LifecycleEvent::PreShutdown, |_hook| {
        panic!("before-shutdown observer failed");
    });
    let hooks = Arc::new(registry);
    let addr: std::net::SocketAddr = std::net::TcpListener::bind("127.0.0.1:0")
        .expect("ephemeral")
        .local_addr()
        .expect("addr");
    let mut mux = orion_facade::ProtocolMux::new();
    mux.register_stream(Box::new(SlowDrainAdapter));
    let cancellation = orion_contracts::CancellationToken::new();
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Tcp(addr))
        .with_mux(mux)
        .with_invoker(Arc::new(EchoInvoker))
        .with_hooks(Arc::clone(&hooks))
        .with_cancellation(cancellation.clone())
        .build()
        .expect("build");
    let server = tokio::spawn(async move { app.run().await });
    for _ in 0..100 {
        if !ready_seen.lock().expect("hook mutex").is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    cancellation.cancel();
    server.await.expect("server task").expect("run completes despite panic");
    let report = hooks.last_shutdown_report().expect("contained fault recorded");
    assert!(
        report.failures().iter().any(|failure| {
            failure.hook == LifecycleEvent::PreShutdown
                && failure.fault == orion_runtime::HookFault::Panic
        }),
        "before-shutdown panic recorded as contained fault: {:?}",
        report.failures()
    );
}
