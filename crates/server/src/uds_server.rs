//! Unix domain socket HTTP listener reusing the TCP connection pipeline.

use std::net::SocketAddr;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::sync::Arc;

use orion_contracts::{CancellationToken, DomainError, OperationInvoker};

use crate::http_drain;
use crate::peer_auth::extract_unix_peer_credentials;
use crate::http_dispatch::{handle_connection_guarded, internal};
use crate::http_server::wait_cancelled;
use crate::http_targets::ConnectionTargets;
use orion_mux::mux::ProtocolMux;
use orion_mux::peer_auth::UdsPeerPolicy;
use orion_runtime::HookRegistry;
use crate::pipeline::Pipeline;
use crate::route_policies::RoutePolicies;

/// Accepts one connection, retrying transient failures (interrupted,
/// aborted, or `EMFILE`/`ENFILE` descriptor exhaustion) with bounded
/// exponential backoff until success, cancellation, or a permanent error.
#[cfg(all(feature = "uds", unix))]
async fn accept_with_retry(
    listener: &tokio::net::UnixListener,
    cancellation: &CancellationToken,
) -> Result<Option<tokio::net::UnixStream>, DomainError> {
    const INITIAL_BACKOFF_MS: u64 = 5;
    const MAX_BACKOFF_MS: u64 = 250;
    let mut backoff_ms = INITIAL_BACKOFF_MS;
    loop {
        match listener.accept().await {
            Ok((stream, _)) => return Ok(Some(stream)),
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::Interrupted | std::io::ErrorKind::ConnectionAborted
                ) || matches!(err.raw_os_error(), Some(23 | 24)) =>
            {
                if cancellation.is_cancelled() {
                    return Ok(None);
                }
                tokio::select! {
                    () = tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)) => {}
                    () = wait_cancelled(cancellation) => return Ok(None),
                }
                backoff_ms = backoff_ms.saturating_mul(2).min(MAX_BACKOFF_MS);
            }
            Err(_) => return Err(internal("unix accept failed")),
        }
    }
}

/// Serves HTTP/1.1 over a Unix domain socket with the same dispatch path as TCP.
///
/// # Errors
///
/// Returns [`DomainError`] when binding or accepting fails.
///
/// # Panics
///
/// Panics only if the synthetic peer address cannot be parsed (constant input).
#[cfg(all(feature = "uds", unix))]
#[expect(clippy::too_many_arguments, reason = "mirrors the TCP listener wiring")]
pub async fn serve_http_unix_with_drain_ms(
    path: std::path::PathBuf,
    mux: Arc<ProtocolMux>,
    invoker: Arc<dyn OperationInvoker>,
    factory: Arc<dyn Fn() -> Pipeline + Send + Sync>,
    admission: Option<crate::admission::ConnectionAdmission>,
    policies: RoutePolicies,
    cancellation: CancellationToken,
    peer_policy: Option<UdsPeerPolicy>,
    hooks: Option<Arc<HookRegistry>>,
    shutdown_drain_ms: u64,
    socket_mode: Option<u32>,
) -> Result<(), DomainError> {
    #[cfg(feature = "wss")]
    if let Some(gateway) = policies.wss.clone() {
        gateway.spawn_keepalive(cancellation.clone());
    }
    let listener = tokio::net::UnixListener::bind(&path)
        .map_err(|_err| internal("unix bind failed"))?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(socket_mode.unwrap_or(0o600)))
        .map_err(|_err| internal("unix socket permissions failed"))?;
    let policy = if let Some(policy) = peer_policy {
        policy
    } else {
        let meta = std::fs::metadata(&path)
            .map_err(|_err| internal("unix socket metadata failed"))?;
        UdsPeerPolicy::new([meta.uid()], [meta.gid()])
    };
    let peer: SocketAddr = "127.0.0.1:0".parse().expect("synthetic peer");
    if let Some(hooks) = &hooks {
        let _ready_emitted = hooks.emit_listener_ready_once_with_addr(&path.display().to_string());
    }
    let policies = Arc::new(policies);
    let in_flight = orion_runtime::InFlightTracker::new();
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            Some(_joined) = tasks.join_next(), if !tasks.is_empty() => {}
            accepted = accept_with_retry(&listener, &cancellation) => {
                let Some(mut stream) = accepted? else {
                    continue;
                };
                let creds = match extract_unix_peer_credentials(&stream)
                    .and_then(|creds| policy.authorize(&creds).map(|()| creds))
                {
                    Ok(creds) => creds,
                    Err(err) => {
                        crate::access_log::reject_observed(
                            &mut stream,
                            policies.access_log.as_ref(),
                            None,
                            std::time::Instant::now(),
                            err.kind().http_status(),
                            &err,
                            policies.telemetry_gate,
                        )
                        .await;
                        continue;
                    }
                };
                let conn_guard = match admission.as_ref().map(crate::admission::ConnectionAdmission::accept) {
                    Some(Ok(guard)) => Some(guard),
                    Some(Err(err)) => {
                        crate::access_log::reject_observed(&mut stream, policies.access_log.as_ref(), None, std::time::Instant::now(), 503, &err, policies.telemetry_gate).await;
                        continue;
                    }
                    None => None,
                };
                let targets = ConnectionTargets {
                    mux: Arc::clone(&mux),
                    invoker: Arc::clone(&invoker),
                    factory: Arc::clone(&factory),
                    admission: admission.clone(),
                    policies: Arc::clone(&policies),
                    cancellation: cancellation.clone(),
                    hooks: hooks.clone(),
                    transport_security: crate::http_version::TransportSecurity::Plain,
                    peer_credentials: Some(creds),
                };
                let flight_guard = in_flight.enter(format!("uds:{}", path.display()));
                tasks.spawn(async move {
                    let _flight_guard = flight_guard;
                    handle_connection_guarded(stream, peer, targets, crate::HttpTransportVersion::Http1, conn_guard).await;
                });
            }
            () = wait_cancelled(&cancellation) => {
                if let Some(hooks) = &hooks {
                    let _before_emitted = hooks.emit_pre_shutdown_once_with_signal("cancellation");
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
                if std::fs::symlink_metadata(&path).is_ok_and(|meta| meta.file_type().is_socket()) {
                    let _ = std::fs::remove_file(&path);
                }
                return Ok(());
            }
        }
    }
}

/// Serves UDS with the default drain timeout.
///
/// # Errors
///
/// Returns [`DomainError`] on bind or accept failure.
#[expect(clippy::too_many_arguments, reason = "mirrors the TCP listener wiring")]
pub async fn serve_http_unix(
    path: std::path::PathBuf,
    mux: Arc<ProtocolMux>,
    invoker: Arc<dyn OperationInvoker>,
    factory: Arc<dyn Fn() -> Pipeline + Send + Sync>,
    admission: Option<crate::admission::ConnectionAdmission>,
    policies: RoutePolicies,
    cancellation: CancellationToken,
    peer_policy: Option<UdsPeerPolicy>,
    hooks: Option<Arc<HookRegistry>>,
) -> Result<(), DomainError> {
    serve_http_unix_with_drain_ms(path, mux, invoker, factory, admission, policies, cancellation, peer_policy, hooks, crate::server_config::ServerTimeouts::default().shutdown_drain_ms, None).await
}

