//! End-to-end `App::run` HTTP/3 over UDP (`BindAddress::Udp`) integration tests (`feature = "http3"`).

#[cfg(feature = "http3")]
use std::collections::BTreeMap;
#[cfg(feature = "http3")]
use std::net::{SocketAddr, UdpSocket};
#[cfg(feature = "http3")]
use std::sync::{Arc, Mutex};

#[cfg(feature = "http3")]
use orion_contracts::{
    AccessLogMode, BoxFuture, CallContext, CancellationToken, DomainError, LogSink,
    OperationCall, OperationInvoker, OperationOutput,
};
#[cfg(feature = "http3")]
use orion_mux::mux::{HttpAdapterResponse, HttpProtocolAdapter, MatchPriority};
#[cfg(feature = "http3")]
use orion_mux::ProtocolMux; use orion_server::{AppBuilder, BindAddress, Pipeline, StartMode};
#[cfg(feature = "http3")]
use orion_runtime::{HookRegistry, LifecycleEvent};
#[cfg(feature = "http3")]
use orion_transport_h3::client::roundtrip_h3_pinned;

#[cfg(feature = "http3")]
#[derive(Debug, Default)]
struct MemoryLogSink(Arc<Mutex<Vec<String>>>);

#[cfg(feature = "http3")]
impl LogSink for MemoryLogSink {
    fn emit(&self, line: &str) {
        self.0.lock().expect("log lock").push(String::from(line));
    }
}

#[cfg(feature = "http3")]
#[derive(Debug, Default)]
struct NoopInvoker;

#[cfg(feature = "http3")]
impl OperationInvoker for NoopInvoker {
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

#[cfg(feature = "http3")]
#[derive(Debug)]
struct OrdersH3Adapter(Arc<Mutex<Option<String>>>);

#[cfg(feature = "http3")]
impl HttpProtocolAdapter for OrdersH3Adapter {
    fn name(&self) -> &'static str {
        "orders-h3"
    }

    fn matches_http(&self, method: &str, path: &str, _upgrade: Option<&str>) -> MatchPriority {
        if method == "GET" && (path == "/orders" || path == "/panic") {
            MatchPriority::Dedicated
        } else {
            MatchPriority::NoMatch
        }
    }

    fn routes_metadata(&self) -> &'static [(&'static str, &'static str)] {
        &[("GET", "/orders"), ("GET", "/panic")]
    }

    fn handle_http(
        &self,
        method: &str,
        path: &str,
        _body: &[u8],
        headers: &BTreeMap<String, String>,
        _invoker: Option<&dyn OperationInvoker>,
    ) -> Option<Result<HttpAdapterResponse, DomainError>> {
        assert!(!(method == "GET" && path == "/panic"), "simulated h3 adapter panic");
        if method == "GET" && path == "/orders" {
            *self.0.lock().expect("cookie lock") = headers.get("cookie").cloned();
            Some(Ok(HttpAdapterResponse {
                status: 200,
                body: b"h3-order-ok".to_vec(),
                headers: BTreeMap::from([(String::from("content-type"), String::from("text/plain"))]),
            }))
        } else {
            None
        }
    }
}

#[cfg(feature = "http3")]
fn ephemeral_h3_identity() -> (Vec<u8>, Vec<u8>) {
    let dir = std::env::temp_dir().join(format!("orion-h3-app-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("ephemeral tls dir");
    let config_path = dir.join("openssl.cnf");
    std::fs::write(
        &config_path,
        "[req]\ndistinguished_name = dn\nx509_extensions = v3_ext\nprompt = no\n[dn]\nCN = localhost\n[v3_ext]\nsubjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid:always\nbasicConstraints = CA:true\nkeyUsage = digitalSignature, keyEncipherment\nsubjectAltName = DNS:localhost, IP:127.0.0.1\n",
    )
    .expect("openssl config");
    let key_path = dir.join("key.pem");
    let cert_path = dir.join("cert.pem");
    let output = std::process::Command::new("openssl")
        .args([
            "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", key_path.to_str().expect("key path utf8"),
            "-out", cert_path.to_str().expect("cert path utf8"),
            "-days", "1", "-nodes", "-config", config_path.to_str().expect("config path utf8"),
        ])
        .output()
        .expect("openssl available");
    assert!(output.status.success(), "openssl failed: {}", String::from_utf8_lossy(&output.stderr));
    let cert = std::fs::read(&cert_path).expect("cert");
    let key = std::fs::read(&key_path).expect("key");
    let _ = std::fs::remove_dir_all(&dir);
    (cert, key)
}

#[cfg(feature = "http3")]
#[expect(clippy::too_many_lines, reason = "single H3 end-to-end scenario keeps assertions contiguous")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_run_serves_http3_over_udp_with_hooks_logs_and_body_cap() {
    let probe_udp = UdpSocket::bind("127.0.0.1:0").expect("ephemeral udp");
    let addr: SocketAddr = probe_udp.local_addr().expect("udp addr");
    drop(probe_udp);

    let (cert_pem, key_pem) = ephemeral_h3_identity();
    let seen_hooks = Arc::new(Mutex::new(Vec::new()));
    let mut hooks = HookRegistry::new();
    for hook in [LifecycleEvent::ListenerReady, LifecycleEvent::PreShutdown] {
        let log = Arc::clone(&seen_hooks);
        hooks.subscribe("lifecycle", hook, move |fired| {
            log.lock().expect("hook lock").push(fired);
        });
    }
    let logs = Arc::new(Mutex::new(Vec::new()));
    let cookie_seen = Arc::new(Mutex::new(None));
    let mut mux = ProtocolMux::new();
    mux.register_http(Box::new(OrdersH3Adapter(Arc::clone(&cookie_seen))));

    let cancel = CancellationToken::new();
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Udp(addr))
        .with_h3_tls_pem(cert_pem.clone(), key_pem)
        .with_mux(mux)
        .with_invoker(Arc::new(NoopInvoker))
        .with_pipeline_factory(Arc::new(|| Pipeline::new().with_max_body_bytes(64)))
        .with_access_log(Arc::new(MemoryLogSink(Arc::clone(&logs))), AccessLogMode::All)
        .with_hooks(Arc::new(hooks))
        .with_cancellation(cancel.clone())
        .build()
        .expect("build h3 app");

    let server = tokio::spawn(async move { app.run().await });
    for _ in 0..80 {
        if seen_hooks.lock().expect("hook lock").contains(&LifecycleEvent::ListenerReady) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    }
    assert!(
        seen_hooks.lock().expect("hook lock").contains(&LifecycleEvent::ListenerReady),
        "ListenerReady must fire after UDP QUIC bind"
    );

    let ok_res = roundtrip_h3_pinned(
        addr,
        "localhost",
        &cert_pem,
        "GET",
        "/orders",
        &[(String::from("cookie"), String::from("a=1")), (String::from("cookie"), String::from("b=2"))],
        b"",
    )
    .await
    .expect("h3 GET /orders");
    assert_eq!(ok_res.status, 200, "GET /orders over H3 must return 200");
    assert_eq!(ok_res.body, b"h3-order-ok", "GET /orders body mismatch");
    assert_eq!(cookie_seen.lock().expect("cookie lock").as_deref(), Some("a=1; b=2"), "cookies must fold with '; '");
    assert!(
        ok_res.headers.get("alt-svc").is_some_and(|v| v.contains(&format!("h3=\":{}\"", addr.port()))),
        "missing Alt-Svc header: {:?}",
        ok_res.headers
    );
    assert!(ok_res.headers.contains_key("strict-transport-security"), "H3 must emit HSTS header");

    let big_res = roundtrip_h3_pinned(
        addr,
        "localhost",
        &cert_pem,
        "POST",
        "/too-big",
        &[],
        &[b'x'; 65],
    )
    .await
    .expect("h3 413 response");
    assert_eq!(big_res.status, 413, "oversized H3 body must return 413");

    let gzip_res = roundtrip_h3_pinned(
        addr,
        "localhost",
        &cert_pem,
        "POST",
        "/echo",
        &[(String::from("content-encoding"), String::from("gzip"))],
        &orion_codec::gzip_compress(b"hello"),
    )
    .await
    .expect("h3 gzip response");
    assert_eq!(gzip_res.status, 200, "gzip request decoded in H3: {:?}", gzip_res.body);
    assert_eq!(gzip_res.body, b"hello");
    let bomb_res = roundtrip_h3_pinned(
        addr,
        "localhost",
        &cert_pem,
        "POST",
        "/echo",
        &[(String::from("content-encoding"), String::from("gzip"))],
        &orion_codec::gzip_compress(&[b'a'; 512]),
    )
    .await
    .expect("h3 gzip bomb response");
    assert_eq!(bomb_res.status, 413, "gzip bomb rejected in H3");

    let panic_res = roundtrip_h3_pinned(addr, "localhost", &cert_pem, "GET", "/panic", &[], b"")
        .await
        .expect("h3 panic must isolate into 500");
    assert_eq!(panic_res.status, 500, "panicking H3 handler must yield 500 problem JSON");
    assert!(
        String::from_utf8_lossy(&panic_res.body).contains("\"internal_error\""),
        "expected redacted internal_error in 500 body: {:?}",
        String::from_utf8_lossy(&panic_res.body)
    );

    let captured_logs = logs.lock().expect("logs lock").clone();
    assert!(captured_logs.iter().any(|l| l.contains("status=200")), "missing 200 access_log: {captured_logs:?}");
    assert!(
        captured_logs.iter().any(|l| l.contains("status=413") && l.contains("H3_BODY_TOO_LARGE")),
        "missing 413 access_log: {captured_logs:?}"
    );
    assert!(
        captured_logs.iter().any(|l| l.contains("status=500") && l.contains("H3_HANDLER_PANIC")),
        "missing 500 panic access_log: {captured_logs:?}"
    );

    cancel.cancel();
    let outcome = server.await.expect("h3 server join");
    assert!(outcome.is_ok(), "H3 server shutdown must succeed: {outcome:?}");
    assert!(
        seen_hooks.lock().expect("hook lock").contains(&LifecycleEvent::PreShutdown),
        "PreShutdown must fire on H3 shutdown"
    );
}
