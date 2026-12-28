//! Dedicated bounded concurrent HTTP listener for admin probes and metrics.

use std::net::SocketAddr;
use std::sync::Arc;

use orion_contracts::{CancellationToken, DomainError};
use tokio::net::TcpListener;

use crate::access_log::{
    AccessLogRuntime, capture_log_fields, elapsed_ms, reject_observed,
    reject_observed_with_security_mode, unix_ms_u64,
};
use crate::admission::ConnectionAdmission;
use crate::http_dispatch::{correlation_headers, internal, sanitize_inbound};
use crate::http_io::{
    ConnectionDisposition, ResponseBodyMode, ResponseWriteOptions, read_request_with_timeouts,
    write_response_with_version,
};
use crate::http_probe::{liveness_report_indicators, readiness_report_indicators};
use crate::http_server::wait_cancelled;
use crate::http_version::TransportSecurity;
use orion_mux::mux::ProtocolMux;
use crate::route_policies::{RegisteredHealthProbes, RoutePolicies, TelemetryGate};
use crate::server_config::ServerTimeouts;

const ADMIN_MAX_CONNECTIONS: usize = 64;

/// Serves admin probes on a dedicated listener.
///
/// # Errors
/// Returns [`DomainError`] on bind or listener setup failure.
pub async fn serve_admin(
    addr: SocketAddr,
    cancellation: CancellationToken,
    metrics: Option<Arc<crate::admission::ProviderVitals>>,
) -> Result<(), DomainError> {
    serve_admin_with_config(addr, cancellation, metrics, None).await
}

/// Serves admin probes with an explicit probe configuration.
///
/// # Errors
/// Returns [`DomainError`] on bind or listener setup failure.
pub async fn serve_admin_with_config(
    addr: SocketAddr,
    cancellation: CancellationToken,
    metrics: Option<Arc<crate::admission::ProviderVitals>>,
    config: Option<&orion_mux::mux::ProbeConfig>,
) -> Result<(), DomainError> {
    serve_admin_with_registry(addr, cancellation, metrics, config, None, None, None).await
}

/// Bundled runtime dependencies served by the admin HTTP listener.
#[derive(Clone, Default)]
pub(crate) struct AdminRuntimeConfig {
    pub(crate) metrics: Option<Arc<crate::admission::ProviderVitals>>,
    pub(crate) container: Option<Arc<std::sync::Mutex<orion_runtime::ProviderCatalog>>>,
    pub(crate) probe_config: Option<orion_mux::mux::ProbeConfig>,
    pub(crate) registry: Option<Arc<orion_contracts::metrics_registry::InstrumentCatalog>>,
    pub(crate) slo: Option<crate::http_metrics::SloWindow>,
    pub(crate) span_runtime: Option<crate::server_span::SpanRuntime>,
    pub(crate) stats_reporter: Option<Arc<crate::stats_reporter::StatsReporter>>,
    pub(crate) health_probes: RegisteredHealthProbes,
    pub(crate) health_probe_timeout_ms: u64,
    pub(crate) admission: Option<ConnectionAdmission>,
    pub(crate) access_log: Option<AccessLogRuntime>,
    pub(crate) trusted_proxies: Vec<String>,
    pub(crate) live_trusted_proxies: Option<crate::proxy_trust::LiveTrustedProxies>,
    pub(crate) timeouts: Option<ServerTimeouts>, pub(crate) max_connections: usize,
    /// Per-request body cap for admin connections (`0` = the 64 KiB default).
    pub(crate) max_body_bytes: usize,
    /// Seconds between profile captures (`0` = the 60 s default).
    pub(crate) profile_cooldown_secs: u64,
    /// Optional runtime switch pausing TCP acceptance across clones.
    pub(crate) accept_control: Option<std::sync::Arc<crate::tcp_accept::AcceptControl>>,
    /// Per-socket options applied to every accepted admin TCP connection.
    pub(crate) tcp_accept_options: crate::tcp_accept::TcpAcceptOptions, pub(crate) started_at: Option<std::time::Instant>,
    #[cfg(all(feature = "resilience", feature = "toml-config"))]
    pub(crate) operational_config: Option<crate::config_reload::OperationalConfig>,
    #[cfg(all(feature = "resilience", feature = "toml-config"))]
    pub(crate) operational_gate: Option<std::sync::Arc<crate::config_reload::FlagGateGuard>>,
    /// Unix-seconds of the last profile capture (shared across connections
    /// for the 60 s profile cooldown; `0` means never captured).
    pub(crate) profile_last_capture_secs: std::sync::Arc<std::sync::atomic::AtomicU64>,
    /// Consumer-supplied profile capture served at `/debug/pprof/*` when set.
    pub(crate) profiler: Option<std::sync::Arc<dyn crate::profiling::ProfileCapturePort>>,
    /// Optional access guard applied to every admin request before dispatch.
    pub(crate) authorizer: Option<Arc<dyn crate::admin_auth::AdminAuthorizer>>,
}

/// Evaluates registered health indicators on `/_live`, `/_ready`, `/_health`,
/// `/_liveness`, or `/_readiness` when at least one indicator is configured.
pub(crate) async fn evaluate_registered_probe(
    path: &str,
    cancellation: &CancellationToken,
    indicators: &RegisteredHealthProbes,
    timeout_ms: u64,
    config: Option<&orion_mux::mux::ProbeConfig>,
) -> Option<(u16, String)> {
    use orion_mux::mux::ProbeKind;
    if indicators.0.is_empty() {
        return None;
    }
    let live_cfg = config.is_none_or(|cfg| cfg.path_for(ProbeKind::Live).is_some());
    let ready_cfg = config.is_none_or(|cfg| cfg.path_for(ProbeKind::Ready).is_some());
    let readiness_cfg = config.is_none_or(|cfg| cfg.path_for(ProbeKind::Readiness).is_some());
    let health_cfg = config.is_none_or(|cfg| cfg.path_for(ProbeKind::Health).is_some());
    let live = (live_cfg && matches!(path, "/_live" | "/_liveness" | "/health/live"))
        || config.and_then(|cfg| cfg.path_for(ProbeKind::Live)) == Some(path);
    let ready = (ready_cfg && matches!(path, "/_ready" | "/health/ready"))
        || (readiness_cfg && matches!(path, "/_readiness" | "/health/ready"))
        || config.and_then(|cfg| cfg.path_for(ProbeKind::Ready)) == Some(path)
        || config.and_then(|cfg| cfg.path_for(ProbeKind::Readiness)) == Some(path);
    let health = (health_cfg && matches!(path, "/_health" | "/health"))
        || config.and_then(|cfg| cfg.path_for(ProbeKind::Health)) == Some(path);
    if !live && !ready && !health {
        return None;
    }
    let budget_ms = if timeout_ms == 0 {
        crate::http_probe::DEFAULT_HEALTH_PROBE_TIMEOUT_MS
    } else {
        timeout_ms
    };
    let refs: Vec<(&str, &dyn orion_contracts::HealthProbe)> = indicators
        .0
        .iter()
        .map(|(name, indicator)| {
            let item: &dyn orion_contracts::HealthProbe = indicator.as_ref();
            (name.as_str(), item)
        })
        .collect();
    if ready {
        if cancellation.is_cancelled() {
            return Some((503, String::from("draining")));
        }
        return Some(readiness_report_indicators(&refs, budget_ms).await);
    }
    if live {
        return Some(liveness_report_indicators(&refs, budget_ms).await);
    }
    if cancellation.is_cancelled() {
        return Some((503, String::from("draining")));
    }
    let (live_code, live_report) = liveness_report_indicators(&refs, budget_ms).await;
    let (ready_code, ready_report) = readiness_report_indicators(&refs, budget_ms).await;
    let status = if live_code == 503 || ready_code == 503 {
        503
    } else if live_code == 207 || ready_code == 207 {
        207
    } else {
        200
    };
    Some((status, format!("live:{live_report}|ready:{ready_report}")))
}

/// Serves admin probes with an optional custom metrics registry.
///
/// # Errors
/// Returns [`DomainError`] on bind or listener setup failure.
pub(crate) async fn serve_admin_with_registry(
    addr: SocketAddr,
    cancellation: CancellationToken,
    metrics: Option<Arc<crate::admission::ProviderVitals>>,
    config: Option<&orion_mux::mux::ProbeConfig>,
    registry: Option<Arc<orion_contracts::metrics_registry::InstrumentCatalog>>,
    slo: Option<crate::http_metrics::SloWindow>,
    span_runtime: Option<crate::server_span::SpanRuntime>,
) -> Result<(), DomainError> {
    serve_admin_runtime(
        addr,
        cancellation,
        AdminRuntimeConfig {
            metrics,
            probe_config: config.cloned(),
            registry,
            slo,
            span_runtime,
            ..AdminRuntimeConfig::default()
        },
    )
    .await
}

/// Serves the admin listener with a process stats reporter sampled
/// into `/metrics`, without probe/registry configuration.
///
/// # Errors
///
/// Returns [`DomainError`] on bind or listener setup failure.
pub async fn serve_admin_with_stats_reporter(
    addr: SocketAddr,
    cancellation: CancellationToken,
    reporter: Arc<crate::stats_reporter::StatsReporter>,
) -> Result<(), DomainError> {
    serve_admin_runtime(
        addr,
        cancellation,
        AdminRuntimeConfig { stats_reporter: Some(reporter), ..AdminRuntimeConfig::default() },
    )
    .await
}

/// Serves admin probes and metrics with the full bundled runtime configuration.
///
/// # Errors
/// Returns [`DomainError`] on bind or listener setup failure.
pub(crate) async fn serve_admin_runtime(
    addr: SocketAddr,
    cancellation: CancellationToken,
    runtime: AdminRuntimeConfig,
) -> Result<(), DomainError> {
    crate::admin_auth::validate_admin_bind(addr, runtime.authorizer.as_ref())?;
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|_err| internal("admin bind failed"))?;
    serve_admin_runtime_with_listener(listener, cancellation, runtime).await
}

/// Serves an already-bound admin listener.
///
/// Exists so tests can bind first and hand over the listener instead of
/// probing a port, dropping the probe, and racing other tests for the
/// same ephemeral port when the server rebinds.
pub(crate) async fn serve_admin_runtime_with_listener(
    listener: TcpListener,
    cancellation: CancellationToken,
    runtime: AdminRuntimeConfig,
) -> Result<(), DomainError> {
    let config = Arc::new(runtime.probe_config.clone().unwrap_or_default());
    let default_cap = if runtime.max_connections == 0 { ADMIN_MAX_CONNECTIONS } else { runtime.max_connections };
    let admission = runtime.admission.clone().unwrap_or_else(|| ConnectionAdmission::new(default_cap, default_cap));
    loop {
        tokio::select! {
            accepted = crate::tcp_accept::accept_tcp_with_options(&listener, runtime.tcp_accept_options, runtime.accept_control.as_deref()) => {
                let (mut stream, peer) = accepted;
                let conn_guard = match admission.accept() {
                    Ok(guard) => guard,
                    Err(err) => {
                        reject_observed(&mut stream, runtime.access_log.as_ref(), None, std::time::Instant::now(), err.kind().http_status(), &err, admin_telemetry_gate(&runtime)).await;
                        continue;
                    }
                };
                let per_conn = AdminRuntimeConfig {
                    probe_config: Some((*config).clone()),
                    admission: Some(admission.clone()),
                    ..runtime.clone()
                };
                let cancellation = cancellation.clone();
                tokio::spawn(async move {
                    let _guard = conn_guard;
                    handle_admin_connection(stream, peer, &per_conn, &cancellation).await;
                });
            }
            () = wait_cancelled(&cancellation) => return Ok(()),
        }
    }
}

#[expect(clippy::too_many_lines, reason = "admin connection wires parse, rejection modes, logging and response")]
async fn handle_admin_connection(
    mut stream: tokio::net::TcpStream,
    peer: SocketAddr,
    runtime: &AdminRuntimeConfig,
    cancellation: &CancellationToken,
) {
    let started = std::time::Instant::now();
    let timeouts = runtime.timeouts.unwrap_or_default();
    let mut request = match read_request_with_timeouts(
        &mut stream,
        |_| if runtime.max_body_bytes == 0 { crate::http_server::MAX_BODY_BYTES } else { runtime.max_body_bytes },
        timeouts,
    )
    .await
    {
        Ok(request) => request,
        Err(err) => {
            reject_observed(&mut stream, runtime.access_log.as_ref(), None, started, err.kind().http_status(), &err, admin_telemetry_gate(runtime)).await;
            return;
        }
    };
    let body_mode = ResponseBodyMode::for_method(&request.method);
    let mut capture = runtime.access_log.as_ref().map(|_| capture_log_fields(&request));
    let span_capture = runtime.span_runtime.as_ref().map(|sr| {
        crate::server_span::ServerSpanCapture::capture(&request, &ProtocolMux::new(), sr.clone())
    });
    if let (Some(log_cap), Some(span)) = (&mut capture, &span_capture) {
        log_cap.span_id = crate::access_log::hex_bytes(&span.context().span_id);
        if log_cap.trace_id.is_empty() {
            log_cap.trace_id = crate::access_log::hex_bytes(&span.context().trace_id);
        }
    }
    let _req_guard = match runtime.admission.as_ref().map(ConnectionAdmission::start_request) {
        Some(Ok(guard)) => Some(guard),
        Some(Err(err)) => {
            let status = err.kind().http_status();
            reject_observed_with_security_mode(
                &mut stream,
                runtime.access_log.as_ref(),
                capture.as_ref(),
                started,
                status,
                &err,
                TransportSecurity::Plain,
                body_mode,
                crate::http_io::ResponseVersion::Http11,
                admin_telemetry_gate(runtime),
            )
            .await;
            if let Some(span) = &span_capture { span.finish(status); }
            return;
        }
        None => None,
    };
    let admin_policies = RoutePolicies {
        trusted_proxies: runtime.trusted_proxies.clone(),
        trusted_cidrs: crate::proxy_trust::parse_trusted_cidrs(&runtime.trusted_proxies),
        live_trusted_proxies: runtime.live_trusted_proxies.clone(),
        timeouts,
        ..RoutePolicies::default()
    };
    if let Err(err) = sanitize_inbound(&mut request, peer, &admin_policies) {
        let status = err.kind().http_status();
        reject_observed_with_security_mode(
            &mut stream,
            runtime.access_log.as_ref(),
            capture.as_ref(),
            started,
            status,
            &err,
            TransportSecurity::Plain,
            body_mode,
            crate::http_io::ResponseVersion::Http11,
            admin_telemetry_gate(runtime),
        )
        .await;
        if let Some(span) = &span_capture { span.finish(status); }
        return;
    }
    let request_id = crate::request_hooks::normalize_request_id(&mut request, admin_policies.request_id_mode);
    if let Err(err) = crate::admin_auth::authorize_admin(runtime.authorizer.as_ref(), &request) {
        let status = err.kind().http_status();
        reject_observed_with_security_mode(
            &mut stream,
            runtime.access_log.as_ref(),
            capture.as_ref(),
            started,
            status,
            &err,
            TransportSecurity::Plain,
            body_mode,
            crate::http_io::ResponseVersion::Http11,
            admin_telemetry_gate(runtime),
        )
        .await;
        if let Some(span) = &span_capture { span.finish(status); }
        return;
    }
    let ts_ms = unix_ms_u64();
    let response = render::render_admin_response(&request, runtime, cancellation).await;
    admin_telemetry_gate(runtime).record_http_outcome(response.0, started);
    if let Some(access_log) = &runtime.access_log {
        let err_code = (response.0 >= 400).then_some("ADMIN_HTTP_ERROR");
        access_log.emit_captured(
            capture.as_ref(),
            response.0,
            elapsed_ms(started),
            u64::try_from(response.2.len()).unwrap_or(u64::MAX),
            err_code,
        );
    }
    if let Some(span) = &span_capture {
        span.finish(response.0);
    }
    let mut extra = correlation_headers(&request_id, ts_ms);
    for (name, value) in response.1 {
        extra.insert(name, value);
    }
    if request.path == "/metrics" && request.method == "GET" {
        extra.insert(
            String::from("content-type"),
            String::from("text/plain; version=0.0.4; charset=utf-8"),
        );
    } else if request.path == "/metrics" {
        extra.insert(String::from("allow"), String::from("GET"));
    } else if request.path == "/_version" && response.0 == 200 {
        let trimmed = response.2.trim_ascii();
        let content_type = if trimmed.starts_with(b"{") || trimmed.starts_with(b"[") {
            "application/json; charset=utf-8"
        } else {
            "text/plain; charset=utf-8"
        };
        extra.insert(String::from("content-type"), String::from(content_type));
    }
    let options = ResponseWriteOptions::http11(
        TransportSecurity::Plain,
        timeouts,
        ConnectionDisposition::Close,
    )
    .with_body_mode(body_mode);
    let _ = write_response_with_version(&mut stream, response.0, &response.2, &extra, options).await;
}

#[path = "admin_render.rs"]
mod render;

#[cfg(test)]
#[path = "admin_server_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "probe_alias_tests.rs"]
mod probe_alias_tests;

fn admin_telemetry_gate(runtime: &AdminRuntimeConfig) -> TelemetryGate {
    if runtime.registry.is_some()
        || runtime.slo.is_some()
        || runtime.stats_reporter.is_some()
        || runtime.span_runtime.is_some()
        || runtime.metrics.is_some()
    {
        TelemetryGate::On
    } else {
        TelemetryGate::Off
    }
}
