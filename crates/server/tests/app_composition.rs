//! Composition root, start modes and real listener scenarios.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use orion_contracts::{
    BoxFuture, CancellationToken, CallContext, DomainError, OperationCall, OperationInvoker,
    OperationOutput,
};
use orion_mux::{ProbeState, ProtocolMux, SniffDecision, StreamProtocolAdapter}; use orion_server::{AppBuilder, BindAddress, Pipeline, RoutePolicies, StartMode};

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

fn ephemeral_addr() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("ephemeral bind");
    listener.local_addr().expect("local addr")
}

fn builder(addr: SocketAddr) -> AppBuilder {
    AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Tcp(addr))
        .with_invoker(Arc::new(EchoInvoker))
}

fn roundtrip(addr: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("timeout");
    stream.write_all(request.as_bytes()).expect("write");
    let mut response = Vec::new();
    stream.read_to_end(&mut response).expect("read");
    String::from_utf8(response).expect("utf-8")
}

#[derive(Debug)]
struct RecordingDrain {
    observed: Arc<std::sync::atomic::AtomicU64>,
}

impl StreamProtocolAdapter for RecordingDrain {
    fn name(&self) -> &'static str {
        "recorder"
    }

    fn sniff(&self, _prefix: &[u8]) -> SniffDecision {
        SniffDecision::NoMatch
    }

    fn drain(&self, timeout_ms: u64) -> BoxFuture<'_, ()> {
        let observed = Arc::clone(&self.observed);
        Box::pin(async move {
            observed.store(timeout_ms, std::sync::atomic::Ordering::SeqCst);
        })
    }
}

#[test]
fn shutdown_signal_uses_configured_drain_timeout() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(async {
        let observed = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let mut mux = ProtocolMux::new();
        mux.register_stream(Box::new(RecordingDrain {
            observed: Arc::clone(&observed),
        }));
        let token = CancellationToken::new();
        token.cancel();
        orion_server::http_server::serve_http_with_drain_ms(
            ephemeral_addr(),
            Arc::new(mux),
            Arc::new(EchoInvoker),
            Arc::new(Pipeline::new),
            None,
            RoutePolicies::default(),
            token,
            None,
            7_500,
        )
        .await
        .expect("drained listener");
        assert_eq!(
            observed.load(std::sync::atomic::Ordering::SeqCst),
            7_500,
            "configured drain timeout must reach adapters"
        );
        let (status, body) =
            ProtocolMux::handle_admin_probe("/_ready", ProbeState::Draining).expect("probe");
        assert_eq!(status, 503, "draining probe must be unavailable");
        assert_eq!(body, "draining");
    });
}

#[test]
fn start_mode_flags_are_orthogonal() {
    assert!(StartMode::Serve.serves() && !StartMode::Serve.works());
    assert!(!StartMode::WorkOnly.serves() && StartMode::WorkOnly.works());
    assert!(StartMode::ServeAndWork.serves() && StartMode::ServeAndWork.works());
    assert!(!StartMode::Embedded.serves() && !StartMode::Embedded.works());
    assert!(StartMode::All.serves() && StartMode::All.works());
}

#[test]
fn serving_mode_requires_a_listener() {
    let err = AppBuilder::new()
        .with_invoker(Arc::new(EchoInvoker))
        .build()
        .expect_err("listener required");
    assert_eq!(err.code(), "APP_MISSING_DEPENDENCY");
}

#[test]
fn non_embedded_mode_requires_an_invoker() {
    let err = AppBuilder::new()
        .with_bind(BindAddress::Tcp(ephemeral_addr()))
        .build()
        .expect_err("invoker required");
    assert_eq!(err.code(), "APP_MISSING_DEPENDENCY");
}

#[test]
fn embedded_mode_runs_without_dependencies() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let app = AppBuilder::new().with_mode(StartMode::Embedded).build().expect("built");
    rt.block_on(app.run()).expect("embedded run");
}

#[test]
fn real_listener_serves_admin_probe() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(async {
        let addr = ephemeral_addr();
        let app = builder(addr)
            .with_formats_policy(
                orion_server::FormatsPolicy::new()
                    .with_supported_versions(&[2, 3])
                    .with_deprecated_version(2, 1_900_000_000)
                    .with_builtin_endpoints(orion_server::BuiltinFormats::Enabled),
            )
            .build()
            .expect("built");
        let token = app.cancellation();
        let task = tokio::spawn(async move { app.run().await });
        tokio::time::sleep(Duration::from_millis(60)).await;
        let response = tokio::task::spawn_blocking(move || {
            roundtrip(addr, "GET /_ready HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        })
        .await
        .expect("join");
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(response.ends_with("ready"), "{response}");
        token.cancel();
        task.await.expect("join").expect("run");
    });
}

#[test]
fn real_listener_dispatches_through_the_pipeline() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(async {
        let addr = ephemeral_addr();
        let app = builder(addr)
            .with_formats_policy(
                orion_server::FormatsPolicy::new()
                    .with_supported_versions(&[2, 3])
                    .with_deprecated_version(2, 1_900_000_000)
                    .with_builtin_endpoints(orion_server::BuiltinFormats::Enabled),
            )
            .build()
            .expect("built");
        let token = app.cancellation();
        let task = tokio::spawn(async move { app.run().await });
        tokio::time::sleep(Duration::from_millis(60)).await;
        let response = tokio::task::spawn_blocking(move || {
            roundtrip(
                addr,
                "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
            )
        })
        .await
        .expect("join");
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(response.ends_with("hello"), "{response}");
        token.cancel();
        task.await.expect("join").expect("run");
    });
}

#[derive(Debug)]
struct SlowInvoker;

impl OperationInvoker for SlowInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            Ok(OperationOutput {
                status: 200,
                payload: call.payload,
                metadata: BTreeMap::new(),
            })
        })
    }
}

#[test]
fn admission_limits_are_enforced_by_the_listener() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(async {
        let addr = ephemeral_addr();
        let app = AppBuilder::new()
            .with_bind(BindAddress::Tcp(addr))
            .with_invoker(Arc::new(SlowInvoker))
            .with_admission(orion_server::ConnectionAdmission::new(4, 1))
            .build()
            .expect("built");
        let token = app.cancellation();
        let task = tokio::spawn(async move { app.run().await });
        tokio::time::sleep(Duration::from_millis(60)).await;
        let (first, second) = tokio::join!(
            tokio::task::spawn_blocking(move || {
                roundtrip(addr, "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1\r\nConnection: close\r\n\r\na")
            }),
            tokio::task::spawn_blocking(move || {
                roundtrip(addr, "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1\r\nConnection: close\r\n\r\nb")
            })
        );
        let first = first.expect("join");
        let second = second.expect("join");
        let accepted = usize::from(first.starts_with("HTTP/1.1 200 OK"))
            + usize::from(second.starts_with("HTTP/1.1 200 OK"));
        let rejected = usize::from(first.starts_with("HTTP/1.1 503 Service Unavailable"))
            + usize::from(second.starts_with("HTTP/1.1 503 Service Unavailable"));
        assert_eq!(accepted, 1, "first={first}, second={second}");
        assert_eq!(rejected, 1, "first={first}, second={second}");
        token.cancel();
        task.await.expect("join").expect("run");
    });
}

#[test]
fn dedicated_admin_listener_serves_probes() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(async {
        let addr = ephemeral_addr();
        let admin = ephemeral_addr();
        let app = builder(addr).with_admin_bind(admin).build().expect("built");
        let token = app.cancellation();
        let task = tokio::spawn(async move { app.run().await });
        tokio::time::sleep(Duration::from_millis(60)).await;
        let response = tokio::task::spawn_blocking(move || {
            roundtrip(admin, "GET /_live HTTP/1.1\r\nHost: localhost\r\n\r\n")
        })
        .await
        .expect("join");
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(response.ends_with("ok"), "{response}");
        let missing = tokio::task::spawn_blocking(move || {
            roundtrip(admin, "GET /orders HTTP/1.1\r\nHost: localhost\r\n\r\n")
        })
        .await
        .expect("join");
        assert!(missing.starts_with("HTTP/1.1 404 Not Found"), "{missing}");
        token.cancel();
        task.await.expect("join").expect("run");
    });
}

#[test]
fn admin_metrics_reflect_provider_vitals() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(async {
        let addr = ephemeral_addr();
        let admin = ephemeral_addr();
        let health = Arc::new(orion_server::ProviderVitals::new());
        health.record_construct();
        health.record_error("db timeout");
        let app = builder(addr)
            .with_admin_bind(admin)
            .with_metrics(Arc::clone(&health))
            .build()
            .expect("built");
        let token = app.cancellation();
        let task = tokio::spawn(async move { app.run().await });
        tokio::time::sleep(Duration::from_millis(60)).await;
        let response = tokio::task::spawn_blocking(move || {
            roundtrip(admin, "GET /_metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
        })
        .await
        .expect("join");
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(response.contains("\"state\":\"saturated\""), "{response}");
        assert!(response.contains("\"errors\":1"), "{response}");
        assert!(!response.contains("db timeout"), "{response}");
        token.cancel();
        task.await.expect("join").expect("run");
    });
}

#[test]
fn listener_integrates_multipart_versioning_and_post_sse() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(async {
        let addr = ephemeral_addr();
        let app = builder(addr)
            .with_formats_policy(
                orion_server::FormatsPolicy::new()
                    .with_supported_versions(&[2, 3])
                    .with_deprecated_version(2, 1_900_000_000)
                    .with_builtin_endpoints(orion_server::BuiltinFormats::Enabled),
            )
            .build()
            .expect("built");
        let token = app.cancellation();
        let task = tokio::spawn(async move { app.run().await });
        tokio::time::sleep(Duration::from_millis(60)).await;

        let multipart = tokio::task::spawn_blocking(move || {
            roundtrip(
                addr,
                "POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Type: multipart/form-data; boundary=b\r\nContent-Length: 59\r\nConnection: close\r\n\r\n--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--b--\r\n",
            )
        })
        .await
        .expect("join");
        assert!(multipart.starts_with("HTTP/1.1 200 OK"), "{multipart}");
        assert!(multipart.contains("\"parts\":1"), "{multipart}");

        let retired = tokio::task::spawn_blocking(move || {
            roundtrip(addr, "GET /orders HTTP/1.1\r\nHost: localhost\r\nAccept-Version: 1\r\nConnection: close\r\n\r\n")
        })
        .await
        .expect("join");
        assert!(retired.starts_with("HTTP/1.1 410 Gone"), "{retired}");

        let sse = tokio::task::spawn_blocking(move || {
            roundtrip(
                addr,
                "POST /stream HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nAccept: text/event-stream\r\nContent-Length: 7\r\nConnection: close\r\n\r\n{\"x\":1}",
            )
        })
        .await
        .expect("join");
        assert!(sse.starts_with("HTTP/1.1 200 OK"), "{sse}");
        assert!(sse.contains("data: {\"x\":1}"), "{sse}");
        assert_eq!(sse.matches("content-type:").count(), 1, "{sse}");
        assert!(sse.contains("content-type: text/event-stream"), "{sse}");

        token.cancel();
        task.await.expect("join").expect("run");
    });
}

#[test]
fn malformed_request_gets_bad_request() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(async {
        let addr = ephemeral_addr();
        let app = builder(addr)
            .with_formats_policy(
                orion_server::FormatsPolicy::new()
                    .with_supported_versions(&[2, 3])
                    .with_deprecated_version(2, 1_900_000_000)
                    .with_builtin_endpoints(orion_server::BuiltinFormats::Enabled),
            )
            .build()
            .expect("built");
        let token = app.cancellation();
        let task = tokio::spawn(async move { app.run().await });
        tokio::time::sleep(Duration::from_millis(60)).await;
        let response = tokio::task::spawn_blocking(move || {
            roundtrip(addr, "BROKEN\r\n\r\n")
        })
        .await
        .expect("join");
        assert!(response.starts_with("HTTP/1.1 400 Bad Request"), "{response}");
        token.cancel();
        task.await.expect("join").expect("run");
    });
}

#[test]
fn work_only_mode_exits_on_cancellation() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(async {
        let cancellation = CancellationToken::new();
        let app = AppBuilder::new()
            .with_mode(StartMode::WorkOnly)
            .with_invoker(Arc::new(EchoInvoker))
            .with_cancellation(cancellation.clone())
            .build()
            .expect("built");
        let task = tokio::spawn(async move { app.run().await });
        cancellation.cancel();
        let result = tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("exits")
            .expect("join");
        assert!(result.is_ok());
    });
}

#[test]
fn udp_bind_without_h3_tls_is_rejected_at_runtime() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let addr = ephemeral_addr();
    let app = AppBuilder::new()
        .with_bind(BindAddress::Udp(addr))
        .with_invoker(Arc::new(EchoInvoker))
        .build()
        .expect("built");
    let err = rt.block_on(app.run()).expect_err("udp without tls must fail");
    #[cfg(feature = "http3")]
    assert_eq!(err.code(), "H3_TLS_REQUIRED");
    #[cfg(not(feature = "http3"))]
    assert_eq!(err.code(), "APP_UNSUPPORTED_BIND");
}

#[test]
fn profile_setters_replace_family_defaults() {
    let profile = orion_server::transport_profile::TransportProfile::for_family(orion_server::transport_profile::TransportFamily::Rest)
        .with_max_payload_bytes(123_456)
        .with_max_connections(9)
        .with_in_flight(3)
        .with_rate_limit(7);
    assert_eq!(profile.max_payload_bytes(), 123_456);
    assert_eq!(profile.max_connections(), 9);
    assert_eq!(profile.in_flight(), 3);
    assert_eq!(profile.rate_limit(), 7);
    assert_eq!(profile.uniform_quota().max_response_bytes(), 123_456, "quota rebuilds from the new payload ceiling");
}
