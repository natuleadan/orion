//! HTTPS proxy adapter end-to-end test over a real TLS upstream;
//! TLS fixtures are imported from the shared test helpers.

#![cfg(all(feature = "resilience", feature = "rest", feature = "tls", feature = "h2c"))]
#![allow(missing_docs, reason = "integration test")]

use std::collections::BTreeMap;
use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::time::Duration;

use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, DomainError, OperationCall, OperationInvoker,
    OperationOutput,
};
use orion_facade::{AppBuilder, BindAddress, ServerTlsConfig, StartMode, TlsMinVersion};

struct EchoInvoker;

impl OperationInvoker for EchoInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            let mut out = call.operation.into_bytes();
            out.push(b':');
            out.extend_from_slice(&call.payload);
            Ok(OperationOutput {
                status: 200,
                payload: out,
                metadata: BTreeMap::from([(
                    String::from("content-type"),
                    String::from("text/plain"),
                )]),
            })
        })
    }
}

fn ephemeral_addr() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind ephemeral")
        .local_addr()
        .expect("addr")
}

fn ephemeral_tls_identity() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "orion-facade-h2-tls-{}-{seq}-{stamp}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create temp tls dir");

    let ca_key = dir.join("ca.key.pem");
    let ca_cert = dir.join("ca.cert.pem");
    let ca_cfg = dir.join("ca.cnf");
    std::fs::write(
        &ca_cfg,
        "[req]\ndistinguished_name=dn\nx509_extensions=v3_ca\nprompt=no\n[dn]\nCN=Orion Test CA\n[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n",
    )
    .expect("write ca cnf");
    let ca_out = std::process::Command::new("openssl")
        .args([
            "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", ca_key.to_str().expect("utf8"),
            "-out", ca_cert.to_str().expect("utf8"),
            "-days", "1", "-nodes", "-config", ca_cfg.to_str().expect("utf8"),
        ])
        .output()
        .expect("run openssl ca");
    assert!(ca_out.status.success(), "openssl ca failed: {}", String::from_utf8_lossy(&ca_out.stderr));

    let srv_key = dir.join("srv.key.pem");
    let srv_csr = dir.join("srv.csr.pem");
    let srv_cert = dir.join("srv.cert.pem");
    let srv_cfg = dir.join("srv.cnf");
    std::fs::write(
        &srv_cfg,
        "[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=localhost\n[v3_srv]\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n",
    )
    .expect("write srv cnf");
    let csr_out = std::process::Command::new("openssl")
        .args([
            "req", "-new", "-newkey", "rsa:2048", "-nodes",
            "-keyout", srv_key.to_str().expect("utf8"),
            "-out", srv_csr.to_str().expect("utf8"),
            "-config", srv_cfg.to_str().expect("utf8"),
        ])
        .output()
        .expect("run openssl csr");
    assert!(csr_out.status.success(), "openssl csr failed: {}", String::from_utf8_lossy(&csr_out.stderr));

    let sign_out = std::process::Command::new("openssl")
        .args([
            "x509", "-req", "-in", srv_csr.to_str().expect("utf8"),
            "-CA", ca_cert.to_str().expect("utf8"),
            "-CAkey", ca_key.to_str().expect("utf8"),
            "-CAcreateserial", "-out", srv_cert.to_str().expect("utf8"),
            "-days", "1", "-extensions", "v3_srv", "-extfile", srv_cfg.to_str().expect("utf8"),
        ])
        .output()
        .expect("run openssl sign");
    assert!(sign_out.status.success(), "openssl sign failed: {}", String::from_utf8_lossy(&sign_out.stderr));

    let ca = std::fs::read(&ca_cert).expect("read ca");
    let cert = std::fs::read(&srv_cert).expect("read cert");
    let key = std::fs::read(&srv_key).expect("read key");
    let _ = std::fs::remove_dir_all(&dir);
    (ca, cert, key)
}

fn ready_hooks() -> (Arc<orion_runtime::HookRegistry>, Arc<std::sync::atomic::AtomicBool>) {
    use std::sync::atomic::{AtomicBool, Ordering};
    let flag = Arc::new(AtomicBool::new(false));
    let f2 = Arc::clone(&flag);
    let mut reg = orion_runtime::HookRegistry::new();
    reg.subscribe("ready", orion_runtime::LifecycleEvent::ListenerReady, move |_| {
        f2.store(true, Ordering::Release);
    });
    (Arc::new(reg), flag)
}

async fn wait_ready(flag: &std::sync::atomic::AtomicBool) {
    for _ in 0..80 {
        if flag.load(std::sync::atomic::Ordering::Acquire) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("server did not emit ListenerReady in time");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn https_proxy_forwards_over_tls_to_upstream() {
    let (ca, cert, key) = ephemeral_tls_identity();
    let tls_cfg = ServerTlsConfig {
        cert_chain_pem: cert,
        private_key_pem: key,
        client_ca_pem: None,
        min_tls_version: TlsMinVersion::default(), enable_early_data: false,
    };
    let upstream_addr = ephemeral_addr();
    let (hooks, ready) = ready_hooks();
    let token = CancellationToken::new();
    let upstream_app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Tcp(upstream_addr))
        .with_invoker(Arc::new(EchoInvoker))
        .with_tls_config(&tls_cfg)
        .expect("upstream tls config")
        .with_hooks(hooks)
        .with_cancellation(token.clone())
        .build()
        .expect("upstream builds");
    let upstream_server = tokio::spawn(async move { Box::pin(upstream_app.run()).await });
    wait_ready(&ready).await;

    let proxy_adapter = orion_facade::HttpProxyAdapter::new_https(
        format!("localhost:{}", upstream_addr.port()),
        "/api",
        5_000,
        1 << 20,
        ca,
    )
    .expect("https proxy builds")
    .with_upstream_policy(orion_facade::ProxyUpstreamPolicy::SidecarLoopback);
    let mut mux = orion_facade::ProtocolMux::new();
    mux.register_http(Box::new(proxy_adapter));
    let proxy_app = AppBuilder::default()
        .with_mode(StartMode::Embedded)
        .with_mux(mux)
        .with_invoker(Arc::new(EchoInvoker))
        .build()
        .expect("proxy app builds");
    let serverless = proxy_app.to_serverless().expect("bridge converts");
    let mut request = orion_facade::serverless::ServerlessRequest::new("GET", "/api/orders");
    request.body = b"ping".to_vec();
    let res = serverless.handle(request).await;
    assert_eq!(res.status, 200, "https proxy forwards: {}", String::from_utf8_lossy(&res.body));
    assert!(
        String::from_utf8_lossy(&res.body).contains("GET /orders"),
        "upstream saw the stripped remainder: {}",
        String::from_utf8_lossy(&res.body)
    );
    token.cancel();
    assert!(upstream_server.await.expect("join upstream").is_ok());
}
