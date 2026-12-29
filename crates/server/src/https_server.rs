//! Live TLS termination loop with reloaded certificates.

use std::net::SocketAddr;
use std::sync::Arc;

use orion_contracts::{CancellationToken, DomainError, OperationInvoker};
use orion_runtime::HookRegistry;
use tokio::net::TcpListener;

use crate::http_drain;
use crate::http_dispatch::{handle_connection_guarded, internal};
use crate::http_server::wait_cancelled;
use crate::http_targets::ConnectionTargets;
use orion_mux::mux::ProtocolMux;
use crate::pipeline::Pipeline;
use crate::route_policies::RoutePolicies;

/// Serves the TLS accept loop with live-reloaded termination.
///
/// Each connection completes the TLS handshake against the live acceptor
/// before entering the shared connection path; failed handshakes
/// are dropped without disturbing the loop. The acceptor handle is cheap to
/// clone, so `reload()` on [`orion_transport_rest::ReloadableTlsAcceptor`]
/// rotates certificates without cutting active connections.
///
/// # Errors
/// Returns [`DomainError`] on bind or listener setup failure.
#[cfg(all(feature = "rest", feature = "tls"))]
#[expect(clippy::too_many_arguments, reason = "listener wiring mirrors serve_http plus tls")]
pub async fn serve_https_with_drain_ms(
    addr: SocketAddr,
    tls: orion_transport_rest::ReloadableTlsAcceptor,
    mux: Arc<ProtocolMux>,
    invoker: Arc<dyn OperationInvoker>,
    factory: Arc<dyn Fn() -> Pipeline + Send + Sync>,
    admission: Option<crate::admission::ConnectionAdmission>,
    policies: RoutePolicies,
    cancellation: CancellationToken,
    hooks: Option<Arc<HookRegistry>>,
    shutdown_drain_ms: u64,
) -> Result<(), DomainError> {
    #[cfg(feature = "wss")]
    if let Some(gateway) = policies.wss.clone() {
        gateway.spawn_keepalive(cancellation.clone());
    }
    #[cfg(feature = "reuse-port")]
    let listener = if policies.reuse_port {
        crate::http_server::bind_reuse_port(addr)?
    } else {
        TcpListener::bind(addr)
            .await
            .map_err(|_err| internal("bind failed"))?
    };
    #[cfg(not(feature = "reuse-port"))]
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|_err| internal("bind failed"))?;
    if let Some(ref registry) = hooks {
        let _ = registry.emit_listener_ready_once_with_addr(&addr.to_string());
    }
    let policies = Arc::new(policies);
    let in_flight = orion_runtime::InFlightTracker::new();
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            Some(_joined) = tasks.join_next(), if !tasks.is_empty() => {}
            accepted = crate::tcp_accept::accept_tcp_with_options(&listener, policies.tcp_accept_options, policies.accept_control.as_deref()) => {
                let (stream, peer) = accepted;
                let conn_guard = match admission.as_ref().map(crate::admission::ConnectionAdmission::accept) {
                    Some(Ok(guard)) => Some(guard),
                    Some(Err(_err)) => {
                        // Drop silently before the TLS handshake: writing plaintext
                        // HTTP/1.1 into a raw TLS socket corrupts client TLS parsers.
                        drop(stream);
                        continue;
                    }
                    None => None,
                };
                let acceptor = tls.acceptor();
                let targets = ConnectionTargets {
                    mux: Arc::clone(&mux),
                    invoker: Arc::clone(&invoker),
                    factory: Arc::clone(&factory),
                    admission: admission.clone(),
                    policies: Arc::clone(&policies),
                    cancellation: cancellation.clone(),
                    hooks: hooks.clone(),
                    transport_security: crate::http_version::TransportSecurity::Tls,
                    peer_credentials: None,
                };
                let flight_guard = in_flight.enter(format!("https:{peer}"));
                tasks.spawn(async move {
                    let _flight_guard = flight_guard;
                    if let Ok(tls_stream) = acceptor.accept(stream).await {
                        let is_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2");
                        if is_h2 {
                            #[cfg(feature = "h2c")]
                            crate::http_server::serve_h2_stream(tls_stream, peer, targets, conn_guard).await;
                            #[cfg(not(feature = "h2c"))]
                            drop((tls_stream, conn_guard));
                        } else {
                            // Boxed once per TLS connection to keep the spawned future compact.
                            Box::pin(handle_connection_guarded(
                                tls_stream,
                                peer,
                                targets,
                                crate::HttpTransportVersion::Http1,
                                conn_guard,
                            ))
                            .await;
                        }
                    }
                });
            }
            () = wait_cancelled(&cancellation) => {
                if let Some(ref registry) = hooks {
                    let _ = registry.emit_pre_shutdown_once_with_signal("cancellation");
                }
                http_drain::drain_with_connections(
                    &mux,
                    #[cfg(feature = "wss")]
                    policies.wss.as_deref(),
                    &mut tasks,
                    shutdown_drain_ms,
                    Some(&in_flight),
                    policies.access_log.as_ref().map(|log| log.sink.as_ref()),
                ).await;
                return Ok(());
            }
        }
    }
}

/// Serves HTTPS with the default drain timeout.
///
/// # Errors
///
/// Returns [`DomainError`] on bind or listener setup failure.
#[expect(clippy::too_many_arguments, reason = "listener wiring mirrors serve_http plus tls")]
pub async fn serve_https(
    addr: SocketAddr,
    tls: orion_transport_rest::ReloadableTlsAcceptor,
    mux: Arc<ProtocolMux>,
    invoker: Arc<dyn OperationInvoker>,
    factory: Arc<dyn Fn() -> Pipeline + Send + Sync>,
    admission: Option<crate::admission::ConnectionAdmission>,
    policies: RoutePolicies,
    cancellation: CancellationToken,
    hooks: Option<Arc<HookRegistry>>,
) -> Result<(), DomainError> {
    Box::pin(serve_https_with_drain_ms(addr, tls, mux, invoker, factory, admission, policies, cancellation, hooks, crate::server_config::ServerTimeouts::default().shutdown_drain_ms)).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use orion_contracts::OperationInvoker;

    struct NoopInvoker;

    impl OperationInvoker for NoopInvoker {
        fn invoke<'a>(
            &'a self,
            _ctx: &'a orion_contracts::CallContext,
            _call: orion_contracts::OperationCall,
        ) -> orion_contracts::BoxFuture<'a, Result<orion_contracts::OperationOutput, DomainError>> {
            Box::pin(async {
                Ok(orion_contracts::OperationOutput {
                    status: 200,
                    payload: Vec::new(),
                    metadata: BTreeMap::new(),
                })
            })
        }
    }

    fn ephemeral_server_identity() -> (Vec<u8>, Vec<u8>) {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let stamp = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) { Ok(d) => d.as_nanos(), Err(_) => 0 };
        let dir = std::env::temp_dir().join(format!("orion-tls-ephemeral-{}-{n}-{stamp}", std::process::id()));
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
            .expect("openssl must be available for ephemeral test identity");
        assert!(
            output.status.success(),
            "openssl identity generation failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let cert = std::fs::read(&cert_path).expect("ephemeral cert");
        let key = std::fs::read(&key_path).expect("ephemeral key");
        let _ = std::fs::remove_dir_all(&dir);
        (cert, key)
    }

    #[tokio::test]
    async fn https_binds_reloads_and_drains_on_cancel() {
        let (cert, key) = ephemeral_server_identity();
        let initial = orion_transport_rest::ServerTlsConfig {
            cert_chain_pem: cert.clone(),
            private_key_pem: key.clone(),
            client_ca_pem: None,
            min_tls_version: orion_transport_rest::TlsMinVersion::default(), enable_early_data: false,
        };
        let acceptor = orion_transport_rest::ReloadableTlsAcceptor::new(&initial).expect("acceptor");
        acceptor.reload(&initial).expect("reload");
        assert_eq!(acceptor.reload_count(), 1);
        let token = CancellationToken::new();
        let child = token.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            child.cancel();
        });
        let mux = Arc::new(ProtocolMux::default());
        let invoker: Arc<dyn OperationInvoker> = Arc::new(NoopInvoker);
        let factory: Arc<dyn Fn() -> Pipeline + Send + Sync> = Arc::new(Pipeline::new);
        serve_https(
            "127.0.0.1:0".parse().expect("addr"),
            acceptor,
            mux,
            invoker,
            factory,
            None,
            RoutePolicies::default(),
            token,
            None,
        )
        .await
        .expect("drain");
    }

    #[tokio::test]
    async fn https_emits_ready_pre_shutdown_and_drops_rejected_pre_tls_silently() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::io::AsyncReadExt;

        let (cert, key) = ephemeral_server_identity();
        let initial = orion_transport_rest::ServerTlsConfig {
            cert_chain_pem: cert,
            private_key_pem: key,
            client_ca_pem: None,
            min_tls_version: orion_transport_rest::TlsMinVersion::default(), enable_early_data: false,
        };
        let acceptor = orion_transport_rest::ReloadableTlsAcceptor::new(&initial).expect("acceptor");
        let ready = Arc::new(AtomicBool::new(false));
        let pre_shutdown = Arc::new(AtomicBool::new(false));
        let ready_flag = Arc::clone(&ready);
        let shutdown_flag = Arc::clone(&pre_shutdown);
        let mut registry = HookRegistry::new();
        registry.subscribe("ready", orion_runtime::LifecycleEvent::ListenerReady, move |_| {
            ready_flag.store(true, Ordering::SeqCst);
        });
        registry.subscribe("shutdown", orion_runtime::LifecycleEvent::PreShutdown, move |_| {
            shutdown_flag.store(true, Ordering::SeqCst);
        });
        let hooks = Arc::new(registry);

        let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("probe bind");
        let addr = probe.local_addr().expect("local addr");
        drop(probe);

        let token = CancellationToken::new();
        let server_token = token.clone();
        let mux = Arc::new(ProtocolMux::default());
        let invoker: Arc<dyn OperationInvoker> = Arc::new(NoopInvoker);
        let factory: Arc<dyn Fn() -> Pipeline + Send + Sync> = Arc::new(Pipeline::new);
        let admission = Some(crate::admission::ConnectionAdmission::new(0, 0));
        let server = tokio::spawn(async move {
            serve_https(addr, acceptor, mux, invoker, factory, admission, RoutePolicies::default(), server_token, Some(hooks)).await
        });

        for _ in 0..50 {
            if ready.load(Ordering::SeqCst) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(ready.load(Ordering::SeqCst), "ListenerReady must fire after HTTPS bind");
        assert!(!pre_shutdown.load(Ordering::SeqCst), "PreShutdown must not fire prematurely");

        let mut client = tokio::net::TcpStream::connect(addr).await.expect("tcp connect");
        let mut bytes = Vec::new();
        let read_res = client.read_to_end(&mut bytes).await;
        assert!(bytes.is_empty(), "pre-TLS admission drop must not emit plaintext HTTP/1.1 bytes: {bytes:?} ({read_res:?})");

        token.cancel();
        server.await.expect("server task").expect("serve_https clean shutdown");
        assert!(pre_shutdown.load(Ordering::SeqCst), "PreShutdown must fire before HTTPS drain");
    }
}
