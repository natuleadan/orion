//! `App::run` starts the SIGHUP-driven operational config reload loop.

#[cfg(all(unix, feature = "resilience", feature = "toml-config"))]
use std::collections::BTreeMap;
#[cfg(all(unix, feature = "resilience", feature = "toml-config"))]
use std::net::{SocketAddr, TcpListener};
#[cfg(all(unix, feature = "resilience", feature = "toml-config"))]
use std::sync::Arc;

#[cfg(all(unix, feature = "resilience", feature = "toml-config"))]
use orion_contracts::{
    BoxFuture, CallContext, DomainError, OperationCall, OperationInvoker, OperationOutput,
};
#[cfg(all(unix, feature = "resilience", feature = "toml-config"))]
use orion_server::{AppBuilder, BindAddress, FlagGateGuard, FileConfigSource, StartMode, parse_operational_config};

#[cfg(all(unix, feature = "resilience", feature = "toml-config"))]
#[derive(Debug)]
struct EchoInvoker;

#[cfg(all(unix, feature = "resilience", feature = "toml-config"))]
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

/// Serializes the SIGHUP scenario tests: they signal their own process,
/// so parallel scenarios would cross-trigger each other's reload loops.
#[cfg(all(unix, feature = "resilience", feature = "toml-config"))]
fn sighup_serial_guard() -> std::sync::MutexGuard<'static, ()> {
    static SIGHUP_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    SIGHUP_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(all(unix, feature = "resilience", feature = "toml-config"))]
#[test]
fn sighup_reloads_operational_config_from_app_run() {
    const DISABLED: &str = "max_connections = 32\nmax_concurrent_requests = 8\nrate_limit_per_minute = 120\ndisabled_features = [\"beta\"]\ncors_origins = []\n";
    const ENABLED: &str = "max_connections = 32\nmax_concurrent_requests = 8\nrate_limit_per_minute = 120\ndisabled_features = []\ncors_origins = []\n";
    let _sighup_serial = sighup_serial_guard();

    let path = std::env::temp_dir().join(format!("orion-reload-{}.toml", std::process::id()));
    std::fs::write(&path, DISABLED).expect("write initial config");
    let gate = Arc::new(FlagGateGuard::new(
        parse_operational_config(DISABLED).expect("parse initial"),
    ));
    let addr: SocketAddr = TcpListener::bind("127.0.0.1:0")
        .expect("ephemeral")
        .local_addr()
        .expect("addr");
    let cancellation = orion_contracts::CancellationToken::new();
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Tcp(addr))
        .with_invoker(Arc::new(EchoInvoker))
        .with_config_reload(FileConfigSource::new(&path), Arc::clone(&gate))
        .with_cancellation(cancellation.clone())
        .build()
        .expect("build");

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let server = tokio::spawn(async move { app.run().await });
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        std::fs::write(&path, ENABLED).expect("write replacement");
        let sent = std::process::Command::new("kill")
            .arg("-HUP")
            .arg(std::process::id().to_string())
            .status()
            .expect("send SIGHUP")
            .success();
        assert!(sent, "kill -HUP failed");
        let mut applied = false;
        for _ in 0..100 {
            if gate.is_enabled("beta") {
                applied = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        cancellation.cancel();
        let _ = server.await;
        assert!(applied, "SIGHUP must reload operational config");
    });
    let _ = std::fs::remove_file(&path);
}

#[cfg(all(unix, feature = "resilience", feature = "toml-config", feature = "rest", feature = "tls"))]
#[test]
fn sighup_rotates_pem_material_through_tls_bridge() {
    use std::sync::Arc;
    use orion_server::{PemReloadSource, ServerTlsConfig, TlsMinVersion, TlsReloadBridge};
    let _sighup_serial = sighup_serial_guard();

    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../transport-rest/tests/corpus/tls");
    let eph_dir = std::env::temp_dir().join(format!("orion-tls-ephemeral-{}", std::process::id()));
    std::fs::create_dir_all(&eph_dir).expect("ephemeral tls dir");
    let eph_config = eph_dir.join("openssl.cnf");
    std::fs::write(
        &eph_config,
        "[req]\ndistinguished_name = dn\nx509_extensions = v3_ext\nprompt = no\n[dn]\nCN = localhost\n[v3_ext]\nsubjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid:always\nbasicConstraints = CA:true\nkeyUsage = digitalSignature, keyEncipherment\nsubjectAltName = DNS:localhost, IP:127.0.0.1\n",
    )
    .expect("openssl config");
    let eph_key = eph_dir.join("key.pem");
    let eph_cert = eph_dir.join("cert.pem");
    let eph_output = std::process::Command::new("openssl")
        .args([
            "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", eph_key.to_str().expect("key path utf8"),
            "-out", eph_cert.to_str().expect("cert path utf8"),
            "-days", "1", "-nodes", "-config", eph_config.to_str().expect("config path utf8"),
        ])
        .output()
        .expect("openssl must be available for ephemeral test identity");
    assert!(
        eph_output.status.success(),
        "openssl identity generation failed: {}",
        String::from_utf8_lossy(&eph_output.stderr)
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&eph_key, std::fs::Permissions::from_mode(0o600)).expect("key permissions");
    }
    let mut initial = ServerTlsConfig {
        cert_chain_pem: std::fs::read(&eph_cert).expect("cert"),
        private_key_pem: std::fs::read(&eph_key).expect("key"),
        client_ca_pem: Some(std::fs::read(dir.join("client-ca.pem")).expect("ca")),
        min_tls_version: TlsMinVersion::default(), enable_early_data: false,
    };
    let bridge = Arc::new(TlsReloadBridge::new(&initial).expect("bridge"));
    let source = PemReloadSource::new(eph_cert.clone(), eph_key.clone());
    let config_path = std::env::temp_dir().join(format!("orion-tls-reload-{}.toml", std::process::id()));
    std::fs::write(&config_path, "max_connections = 32\nmax_concurrent_requests = 8\nrate_limit_per_minute = 120\ndisabled_features = []\ncors_origins = []\n").expect("config");
    let gate = Arc::new(FlagGateGuard::new(parse_operational_config(&std::fs::read_to_string(&config_path).expect("read")).expect("parse")));
    let addr: SocketAddr = TcpListener::bind("127.0.0.1:0").expect("ephemeral").local_addr().expect("addr");
    let cancellation = orion_contracts::CancellationToken::new();
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Tcp(addr))
        .with_invoker(Arc::new(EchoInvoker))
        .with_config_reload(FileConfigSource::new(&config_path), Arc::clone(&gate))
        .with_tls_reload(source, Arc::clone(&bridge))
        .with_cancellation(cancellation.clone())
        .build()
        .expect("build");
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime");
    runtime.block_on(async {
        let server = tokio::spawn(async move { app.run().await });
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        let rotated_output = std::process::Command::new("openssl")
            .args([
                "req", "-x509", "-newkey", "rsa:2048",
                "-keyout", eph_key.to_str().expect("key path utf8"),
                "-out", eph_cert.to_str().expect("cert path utf8"),
                "-days", "1", "-nodes", "-config", eph_config.to_str().expect("config path utf8"),
            ])
            .output()
            .expect("openssl rotation");
        assert!(rotated_output.status.success(), "rotation identity: {}", String::from_utf8_lossy(&rotated_output.stderr));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&eph_key, std::fs::Permissions::from_mode(0o600)).expect("key permissions");
        }
        let sent = std::process::Command::new("kill").arg("-HUP").arg(std::process::id().to_string())
            .status().expect("kill").success();
        assert!(sent);
        let mut rotated = false;
        for _ in 0..100 {
            if bridge.reload_count() > 0 { rotated = true; break; }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        cancellation.cancel();
        let _ = server.await;
        assert!(rotated, "SIGHUP must rotate PEM material");
    });
    initial.client_ca_pem = None;
    let _ = std::fs::remove_file(&config_path);
}

#[cfg(all(unix, feature = "resilience", feature = "toml-config"))]
#[test]
fn sighup_survives_invalid_candidate_and_drives_route_flag_gate() {
    use orion_contracts::{
        CallContext, CancellationToken, CorrelationId, ProjectionRole, ReadConsistency, TenantScope,
    };
    use orion_server::{Pipeline, PipelineRequest, RoutePolicy, RouteTable};

    const INITIAL: &str = "max_connections = 32\nmax_concurrent_requests = 8\nrate_limit_per_minute = 120\ndisabled_features = [\"beta\"]\ncors_origins = []\n";
    const ENABLED: &str = "max_connections = 32\nmax_concurrent_requests = 8\nrate_limit_per_minute = 120\ndisabled_features = []\ncors_origins = []\n";

    let _sighup_serial = sighup_serial_guard();
    let path = std::env::temp_dir().join(format!("orion-resilient-reload-{}.toml", std::process::id()));
    std::fs::write(&path, INITIAL).expect("write initial");
    let gate = Arc::new(FlagGateGuard::allowlist(
        parse_operational_config(INITIAL).expect("parse initial"),
        ["beta"],
    ));
    let addr: SocketAddr = TcpListener::bind("127.0.0.1:0").expect("eph").local_addr().expect("addr");
    let cancellation = CancellationToken::new();
    let app = AppBuilder::new()
        .with_mode(StartMode::Serve)
        .with_bind(BindAddress::Tcp(addr))
        .with_invoker(Arc::new(EchoInvoker))
        .with_config_reload(FileConfigSource::new(&path), Arc::clone(&gate))
        .with_cancellation(cancellation.clone())
        .build()
        .expect("build");

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
    rt.block_on(async {
        let server = tokio::spawn(async move { app.run().await });
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;

        std::fs::write(&path, "max_connections = 0\n").expect("write invalid candidate");
        assert!(std::process::Command::new("kill").arg("-HUP").arg(std::process::id().to_string()).status().expect("kill").success());
        for _ in 0..80 {
            if gate.rejected_reloads() > 0 { break; }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(gate.rejected_reloads(), 1, "invalid candidate must be rejected without killing loop");

        std::fs::write(&path, ENABLED).expect("write recovery config");
        assert!(std::process::Command::new("kill").arg("-HUP").arg(std::process::id().to_string()).status().expect("kill").success());
        let mut recovered = false;
        for _ in 0..80 {
            if gate.is_enabled("beta") { recovered = true; break; }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(recovered, "reload loop must recover on subsequent valid SIGHUP");

        let table = RouteTable::new()
            .group("beta_group", RoutePolicy::new().with_flag_gate("beta"))
            .route("/beta", "beta_group");
        let mut pipeline = Pipeline::new()
            .with_route_table(table)
            .with_flag_gate_guard(Arc::clone(&gate));
        let ctx = CallContext::new(TenantScope::Global, CorrelationId::default(), CancellationToken::new(), ReadConsistency::Primary, ProjectionRole::Public);
        let call = OperationCall { operation: String::from("beta.get"), payload: b"ok".to_vec(), metadata: BTreeMap::new() };
        let invoker = EchoInvoker;
        let headers = BTreeMap::new();
        assert!(pipeline.invoke(PipelineRequest::new(&ctx, &call, &invoker, &headers, "GET", "/beta")).await.is_ok());

        gate.reload(parse_operational_config(INITIAL).expect("disable beta")).expect("reload");
        assert!(pipeline.invoke(PipelineRequest::new(&ctx, &call, &invoker, &headers, "GET", "/beta")).await.is_err());

        cancellation.cancel();
        let _ = server.await;
    });
    let _ = std::fs::remove_file(&path);
}
