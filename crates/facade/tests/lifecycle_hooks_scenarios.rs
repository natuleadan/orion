//! Emits request lifecycle hooks around application startup and shutdown.
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use orion_contracts::{
    BoxFuture, CallContext, DomainError, ErrorKind, OperationCall, OperationInvoker, OperationOutput,
};
use orion_facade::{AppBuilder, BindAddress, StartMode};
use orion_runtime::{ALL_HOOKS, HookRegistry, LifecycleHook, SHUTDOWN_HOOKS, STARTUP_HOOKS};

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

fn recording_registry() -> (Arc<HookRegistry>, Arc<Mutex<Vec<LifecycleHook>>>) {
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
fn serve_emits_nine_hooks_even_when_the_bind_fails() {
    let (hooks, seen) = recording_registry();
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Udp("127.0.0.1:0".parse().expect("addr")))
        .with_invoker(Arc::new(EchoInvoker))
        .with_hooks(hooks)
        .build()
        .expect("build");
    let err = runtime().block_on(app.run()).expect_err("unsupported bind");
    assert_eq!(err.code(), "APP_UNSUPPORTED_BIND");
    assert_eq!(err.kind(), ErrorKind::Unavailable);

    let expected: Vec<LifecycleHook> = STARTUP_HOOKS
        .iter()
        .chain(SHUTDOWN_HOOKS.iter())
        .cloned()
        .collect();
    assert_eq!(*seen.lock().expect("hook mutex"), expected);
}

#[test]
fn all_mode_with_precancelled_token_emits_the_same_nine_hooks() {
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

    let expected: Vec<LifecycleHook> = STARTUP_HOOKS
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
    use orion_runtime::LifecycleHook;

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
        LifecycleHook::OnRequestInit,
        LifecycleHook::OnRequestDestroy,
        LifecycleHook::OnError,
    ] {
        assert!(fired.contains(&hook), "missing {hook:?}");
    }

    let mut harness = TestHarness::new();
    harness.spawn_tracked(async {});
    harness.shutdown().await;
}

async fn send(addr: std::net::SocketAddr, host: &str) -> Vec<u8> {
    let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let request = format!("GET /_ready HTTP/1.1\r\nHost: {host}\r\n\r\n");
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
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let ok = send(addr, "localhost").await;
    assert!(!ok.is_empty(), "listener must answer");
    let bad = send(addr, "bad/host").await;
    assert!(
        String::from_utf8_lossy(&bad).contains("FACADE_HOST_INVALID"),
        "hostile host must be rejected"
    );
    cancellation.cancel();
    let _ = server.await;

    let fired = seen.lock().expect("hook mutex").clone();
    for hook in [
        orion_runtime::LifecycleHook::OnRequestInit,
        orion_runtime::LifecycleHook::OnRequestDestroy,
        orion_runtime::LifecycleHook::OnError,
    ] {
        assert!(fired.contains(&hook), "production listener missing {hook:?}");
    }
}
