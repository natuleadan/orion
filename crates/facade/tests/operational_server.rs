//! Operational server profile tests: admin probes, invoker dispatch, HTTPS redirect and config.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use orion_contracts::{
    BoxFuture, CancellationToken, CallContext, DomainError, OperationCall, OperationInvoker,
    OperationOutput,
};
use orion_facade::{
    AppBuilder, HttpAdapterResponse, HttpProtocolAdapter, MatchPriority, OperationalConfig,
    ProtocolMux, StartMode,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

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
struct InvokerProbe {
    observed: Arc<AtomicBool>,
}

impl HttpProtocolAdapter for InvokerProbe {
    fn name(&self) -> &'static str {
        "invoker-probe"
    }

    fn matches_http(&self, method: &str, path: &str, _upgrade: Option<&str>) -> MatchPriority {
        if method == "GET" && path == "/probe" {
            MatchPriority::Dedicated
        } else {
            MatchPriority::NoMatch
        }
    }

    fn handle_http(
        &self,
        _method: &str,
        _path: &str,
        _body: &[u8],
        _headers: &BTreeMap<String, String>,
        invoker: Option<&dyn OperationInvoker>,
    ) -> Option<Result<HttpAdapterResponse, DomainError>> {
        self.observed.store(invoker.is_some(), Ordering::Relaxed);
        Some(Ok(HttpAdapterResponse {
            status: 200,
            body: b"ok".to_vec(),
            headers: BTreeMap::new(),
        }))
    }
}

#[test]
fn admin_probes_are_private_and_version_requires_injection() {
    assert_eq!(
        ProtocolMux::handle_admin_probe_private("/_version", orion_facade::ProbeState::Ready, orion_facade::ProbeScope::Admin),
        None,
        "no version metadata injected by default"
    );
    let configured = orion_facade::mux::ProbeConfig::new().with_version_metadata("9.9.9-test");
    assert_eq!(
        ProtocolMux::handle_admin_probe_configured(
            "/_version",
            orion_facade::ProbeState::Ready,
            orion_facade::ProbeScope::Admin,
            &configured
        ),
        Some((200, "9.9.9-test")),
        "injected version metadata visible on admin listener"
    );
    assert_eq!(
        ProtocolMux::handle_admin_probe_private(
            "/grpc.health.v1.Health",
            orion_facade::ProbeState::Ready,
            orion_facade::ProbeScope::Admin
        ),
        Some((200, "SERVING"))
    );
    assert_eq!(
        ProtocolMux::handle_admin_probe_private("/_version", orion_facade::ProbeState::Ready, orion_facade::ProbeScope::Public),
        None
    );
    assert_eq!(
        ProtocolMux::handle_admin_probe("/_ready", orion_facade::ProbeState::Draining),
        Some((503, "draining"))
    );
}

#[test]
fn real_dispatch_passes_the_invoker_to_adapters() {
    let observed = Arc::new(AtomicBool::new(false));
    let mut mux = ProtocolMux::new();
    mux.register_http(Box::new(InvokerProbe {
        observed: Arc::clone(&observed),
    }));
    let response = mux
        .dispatch_http_with(
            "GET",
            "/probe",
            b"",
            &BTreeMap::new(),
            &EchoInvoker,
        )
        .expect("adapter")
        .expect("response");
    assert_eq!(response.status, 200);
    assert!(observed.load(Ordering::Relaxed));
}

async fn request(addr: SocketAddr, raw: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream.write_all(raw.as_bytes()).await.expect("write");
    let mut buffer = [0_u8; 2_048];
    let read = stream.read(&mut buffer).await.expect("read");
    String::from_utf8_lossy(&buffer[..read]).into_owned()
}

#[test]
fn https_redirect_is_canonical_and_rejects_hostile_hosts() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        drop(listener);
        let token = CancellationToken::new();
        let app = AppBuilder::new()
            .with_mode(StartMode::Serve)
            .with_formats_policy(
                orion_facade::FormatsPolicy::new()
                    .with_supported_versions(&[2, 3])
                    .with_deprecated_version(2, 1_900_000_000),
            )
            .with_bind(orion_facade::BindAddress::Tcp(addr))
            .with_invoker(Arc::new(EchoInvoker))
            .with_https_redirect()
            .with_cancellation(token.clone())
            .build()
            .expect("build");
        let task = tokio::spawn(async move { app.run().await });
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;

        let ok = request(
            addr,
            "GET /orders?a=1 HTTP/1.1\r\nHost: api.example.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(ok.starts_with("HTTP/1.1 308"));
        assert!(ok.contains("Strict-Transport-Security: max-age=31536000"));
        assert!(ok.contains("Location: https://api.example.test/orders?a=1"));

        let hostile = request(addr, "GET /orders HTTP/1.1\r\nHost: invalid/path\r\nConnection: close\r\n\r\n").await;
        assert!(hostile.starts_with("HTTP/1.1 400"), "hostile host rejected at parse: {hostile}");

        token.cancel();
        let _ = task.await;
    });
}

#[test]
fn operational_config_limits_concurrent_connections() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        drop(listener);
        let config = OperationalConfig::try_new(1, 1, 600, Vec::new(), Vec::new(), Vec::new(), String::from("info")).expect("config");
        let token = CancellationToken::new();
        let app = AppBuilder::new()
            .with_mode(StartMode::Serve)
            .with_formats_policy(
                orion_facade::FormatsPolicy::new()
                    .with_supported_versions(&[2, 3])
                    .with_deprecated_version(2, 1_900_000_000),
            )
            .with_bind(orion_facade::BindAddress::Tcp(addr))
            .with_invoker(Arc::new(EchoInvoker))
            .with_operational_config(config)
            .with_cancellation(token.clone())
            .build()
            .expect("build");
        let task = tokio::spawn(async move { app.run().await });
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;

        let _held = TcpStream::connect(addr).await.expect("first connection");
        let rejected = request(addr, "GET /orders HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n").await;
        assert!(rejected.starts_with("HTTP/1.1 503"), "{rejected}");

        token.cancel();
        let _ = task.await;
    });
}

#[test]
fn versioned_request_invokes_real_handler_and_attaches_version_and_deprecation_headers() {
    use orion_contracts::{BoxFuture, CallContext, DomainError, OperationCall, OperationInvoker, OperationOutput};

    struct HandlerEcho;

    impl OperationInvoker for HandlerEcho {
        fn invoke<'a>(
            &'a self,
            _ctx: &'a CallContext,
            call: OperationCall,
        ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
            Box::pin(async move {
                Ok(OperationOutput {
                    status: 200,
                    payload: format!("{{\"handled\":\"{}\"}}", call.operation).into_bytes(),
                    metadata: BTreeMap::new(),
                })
            })
        }
    }

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        drop(listener);
        let token = CancellationToken::new();
        let app = AppBuilder::new()
            .with_mode(StartMode::Serve)
            .with_formats_policy(
                orion_facade::FormatsPolicy::new()
                    .with_supported_versions(&[2, 3])
                    .with_deprecated_version(2, 1_900_000_000),
            )
            .with_bind(orion_facade::BindAddress::Tcp(addr))
            .with_invoker(Arc::new(HandlerEcho))
            .with_cancellation(token.clone())
            .build()
            .expect("build");
        let task = tokio::spawn(async move { app.run().await });
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;

        let res_v2 = request(
            addr,
            "GET /orders HTTP/1.1\r\nHost: api.example.test\r\nAccept-Version: v2\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(res_v2.starts_with("HTTP/1.1 200 OK"), "{res_v2}");
        assert!(res_v2.contains("{\"handled\":\"GET /orders\"}"), "real handler must answer: {res_v2}");
        assert!(res_v2.contains("x-api-version: v2"), "{res_v2}");
        assert!(res_v2.contains("sunset:"), "{res_v2}");

        let res_gone = request(
            addr,
            "GET /orders HTTP/1.1\r\nHost: api.example.test\r\nAccept-Version: 1\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(res_gone.starts_with("HTTP/1.1 410"), "{res_gone}");

        token.cancel();
        let _ = task.await;
    });
}
