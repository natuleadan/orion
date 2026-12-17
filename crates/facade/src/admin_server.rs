//! Dedicated bounded concurrent HTTP listener for admin probes and metrics.

use std::net::SocketAddr;
use std::sync::Arc;

use orion_contracts::{CancellationToken, DomainError};
use tokio::net::TcpListener;

use crate::access_log::{AccessLogRuntime, capture_log_fields, elapsed_ms, record_http_outcome, reject_observed, unix_ms_u64};
use crate::admission::ConnectionAdmission;
use crate::http_dispatch::{correlation_headers, internal, sanitize_inbound};
use crate::http_io::{read_request_with_timeouts, write_response_with_timeouts};
use crate::http_metrics::metrics_body;
use crate::http_probe::{liveness_report_indicators, probe_state, readiness_report_indicators};
use crate::http_server::wait_cancelled;
use crate::http_version::TransportSecurity;
use crate::mux::ProtocolMux;
use crate::route_policies::{RegisteredHealthProbes, RoutePolicies};
use crate::server_config::ServerTimeouts;

const ADMIN_MAX_CONNECTIONS: usize = 64;

/// Serves admin probes on a dedicated listener.
///
/// # Errors
/// Returns [`DomainError`] on bind or accept failure.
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
/// Returns [`DomainError`] on bind or accept failure.
pub async fn serve_admin_with_config(
    addr: SocketAddr,
    cancellation: CancellationToken,
    metrics: Option<Arc<crate::admission::ProviderVitals>>,
    config: Option<&crate::mux::ProbeConfig>,
) -> Result<(), DomainError> {
    serve_admin_with_registry(addr, cancellation, metrics, config, None, None, None).await
}

/// Bundled runtime dependencies served by the admin HTTP listener.
#[derive(Clone, Default)]
pub(crate) struct AdminRuntimeConfig {
    pub(crate) metrics: Option<Arc<crate::admission::ProviderVitals>>,
    pub(crate) probe_config: Option<crate::mux::ProbeConfig>,
    pub(crate) registry: Option<Arc<orion_contracts::metrics_registry::InstrumentCatalog>>,
    pub(crate) slo: Option<crate::http_metrics::SloWindow>,
    pub(crate) span_runtime: Option<crate::server_span::SpanRuntime>,
    pub(crate) health_probes: RegisteredHealthProbes,
    pub(crate) admission: Option<ConnectionAdmission>,
    pub(crate) access_log: Option<AccessLogRuntime>,
    pub(crate) trusted_proxies: Vec<String>,
    pub(crate) live_trusted_proxies: Option<Arc<std::sync::RwLock<Vec<String>>>>,
    pub(crate) timeouts: Option<ServerTimeouts>,
}

/// Evaluates registered health indicators on `/_live`, `/_ready`, `/_health`,
/// `/_liveness`, or `/_readiness` when at least one indicator is configured.
pub(crate) async fn evaluate_registered_probe(
    path: &str,
    cancellation: &CancellationToken,
    indicators: &RegisteredHealthProbes,
) -> Option<(u16, String)> {
    if indicators.0.is_empty() {
        return None;
    }
    let refs: Vec<(&str, &dyn orion_contracts::HealthProbe)> = indicators
        .0
        .iter()
        .map(|(name, indicator)| {
            let item: &dyn orion_contracts::HealthProbe = indicator.as_ref();
            (name.as_str(), item)
        })
        .collect();
    match path {
        "/_ready" | "/_readiness" => {
            if cancellation.is_cancelled() {
                Some((503, String::from("draining")))
            } else {
                Some(readiness_report_indicators(&refs, 2_000).await)
            }
        }
        "/_live" | "/_liveness" => Some(liveness_report_indicators(&refs, 2_000).await),
        "/_health" => {
            if cancellation.is_cancelled() {
                Some((503, String::from("draining")))
            } else {
                let (live_code, live_report) = liveness_report_indicators(&refs, 2_000).await;
                let (ready_code, ready_report) = readiness_report_indicators(&refs, 2_000).await;
                let status = if live_code == 503 || ready_code == 503 {
                    503
                } else if live_code == 207 || ready_code == 207 {
                    207
                } else {
                    200
                };
                Some((status, format!("live:{live_report}|ready:{ready_report}")))
            }
        }
        _ => None,
    }
}

/// Serves admin probes with an optional custom metrics registry.
///
/// # Errors
/// Returns [`DomainError`] on bind or accept failure.
pub(crate) async fn serve_admin_with_registry(
    addr: SocketAddr,
    cancellation: CancellationToken,
    metrics: Option<Arc<crate::admission::ProviderVitals>>,
    config: Option<&crate::mux::ProbeConfig>,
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

/// Serves admin probes and metrics with the full bundled runtime configuration.
///
/// # Errors
/// Returns [`DomainError`] on bind or accept failure.
pub(crate) async fn serve_admin_runtime(
    addr: SocketAddr,
    cancellation: CancellationToken,
    runtime: AdminRuntimeConfig,
) -> Result<(), DomainError> {
    let config = Arc::new(runtime.probe_config.clone().unwrap_or_default());
    let admission = runtime
        .admission
        .clone()
        .unwrap_or_else(|| ConnectionAdmission::new(ADMIN_MAX_CONNECTIONS, ADMIN_MAX_CONNECTIONS));
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|_err| internal("admin bind failed"))?;
    loop {
        tokio::select! {
            accepted = crate::tcp_accept::accept_tcp(&listener) => {
                let (mut stream, peer) = accepted.map_err(|_err| internal("admin accept failed"))?;
                let conn_guard = match admission.accept() {
                    Ok(guard) => guard,
                    Err(err) => {
                        reject_observed(&mut stream, runtime.access_log.as_ref(), None, std::time::Instant::now(), err.kind().http_status(), &err).await;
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
        |_| crate::http_server::MAX_BODY_BYTES,
        timeouts,
    )
    .await
    {
        Ok(request) => request,
        Err(err) => {
            reject_observed(&mut stream, runtime.access_log.as_ref(), None, started, err.kind().http_status(), &err).await;
            return;
        }
    };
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
            reject_observed(&mut stream, runtime.access_log.as_ref(), capture.as_ref(), started, status, &err).await;
            if let Some(span) = &span_capture { span.finish(status); }
            return;
        }
        None => None,
    };
    let admin_policies = RoutePolicies {
        trusted_proxies: runtime.trusted_proxies.clone(),
        live_trusted_proxies: runtime.live_trusted_proxies.clone(),
        timeouts,
        ..RoutePolicies::default()
    };
    if let Err(err) = sanitize_inbound(&mut request, peer, &admin_policies) {
        let status = err.kind().http_status();
        reject_observed(&mut stream, runtime.access_log.as_ref(), capture.as_ref(), started, status, &err).await;
        if let Some(span) = &span_capture { span.finish(status); }
        return;
    }
    let request_id = crate::request_hooks::request_id_from(&request);
    let ts_ms = unix_ms_u64();
    let response = render_admin_response(&request, runtime, cancellation).await;
    record_http_outcome(response.0, started);
    if let Some(access_log) = &runtime.access_log {
        let err_code = (response.0 >= 400).then_some("ADMIN_HTTP_ERROR");
        access_log.emit_captured(
            capture.as_ref(),
            response.0,
            elapsed_ms(started),
            u64::try_from(response.1.len()).unwrap_or(u64::MAX),
            err_code,
        );
    }
    if let Some(span) = &span_capture {
        span.finish(response.0);
    }
    let mut extra = correlation_headers(&request_id, ts_ms);
    if request.path == "/metrics" && request.method == "GET" {
        extra.insert(
            String::from("content-type"),
            String::from("text/plain; version=0.0.4; charset=utf-8"),
        );
    } else if request.path == "/metrics" {
        extra.insert(String::from("allow"), String::from("GET"));
    } else if request.path == "/_version" && response.0 == 200 {
        let trimmed = response.1.trim_ascii();
        let content_type = if trimmed.starts_with(b"{") || trimmed.starts_with(b"[") {
            "application/json; charset=utf-8"
        } else {
            "text/plain; charset=utf-8"
        };
        extra.insert(String::from("content-type"), String::from(content_type));
    }
    let _ = write_response_with_timeouts(&mut stream, response.0, &response.1, &extra, TransportSecurity::Plain, timeouts).await;
}

async fn render_admin_response(
    request: &crate::http_server::HttpRequest,
    runtime: &AdminRuntimeConfig,
    cancellation: &CancellationToken,
) -> (u16, Vec<u8>) {
    let config = runtime.probe_config.as_ref();
    if request.path == "/metrics" && request.method == "GET" {
        let (status, mut body) =
            crate::http_metrics::prometheus_body_with(runtime.registry.as_deref(), runtime.slo);
        if let Some(span_rt) = runtime.span_runtime.as_ref() {
            let dropped_name = orion_contracts::observe::SPAN_CHANNEL_DROPPED_TOTAL;
            let failures_name = orion_contracts::observe::SPAN_EXPORT_FAILURES_TOTAL;
            body.extend_from_slice(
                format!(
                    "# HELP {dropped_name} Spans dropped by the bounded batch channel.\n# TYPE {dropped_name} counter\n{dropped_name} {}\n# HELP {failures_name} Span export or shutdown failures reported by sinks.\n# TYPE {failures_name} counter\n{failures_name} {}\n",
                    span_rt.dropped_spans(),
                    span_rt.export_failures(),
                )
                .as_bytes(),
            );
        }
        return (status, body);
    }
    if request.path == "/metrics" {
        return (405, b"{\"error\":\"method not allowed\"}".to_vec());
    }
    #[cfg(feature = "profiling")]
    if request.path == "/_profile" {
        return crate::profiling::render_profile_response(&request.method);
    }
    if let Some((status, text)) =
        evaluate_registered_probe(&request.path, cancellation, &runtime.health_probes).await
    {
        return (status, text.into_bytes());
    }
    match runtime.metrics.as_ref() {
        Some(health) if request.path == "/_metrics" => metrics_body(health).await,
        _ => ProtocolMux::handle_admin_probe_configured(
            &request.path,
            probe_state(cancellation),
            crate::mux::ProbeScope::Admin,
            config.unwrap_or(&crate::mux::ProbeConfig::default()),
        )
        .map_or((404, b"{\"error\":\"not found\"}".to_vec()), |(status, text)| {
            (status, text.as_bytes().to_vec())
        }),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::{TcpListener, TcpStream};

    use super::serve_admin;

    #[test]
    fn stalled_admin_client_does_not_block_concurrent_metrics_scrape() {
        let probe = TcpListener::bind("127.0.0.1:0").expect("bind probe listener");
        let addr = probe.local_addr().expect("probe addr");
        drop(probe);
        let cancellation = orion_contracts::CancellationToken::new();
        let server_token = cancellation.clone();
        let server = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("rt");
            runtime.block_on(serve_admin(addr, server_token, None))
        });

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut stalled = loop {
            match TcpStream::connect(addr) {
                Ok(s) => break s,
                Err(_) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(err) => panic!("connect stalled client: {err}"),
            }
        };
        stalled
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n")
            .expect("partial head");

        let mut fast = TcpStream::connect(addr).expect("connect fast client");
        fast.set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .expect("timeout");
        fast.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .expect("write");
        let mut out = Vec::new();
        fast.read_to_end(&mut out)
            .expect("fast scrape finishes without waiting on stalled client");
        assert!(String::from_utf8_lossy(&out).starts_with("HTTP/1.1 200"));
        drop(stalled);
        cancellation.cancel();
        assert!(server.join().expect("join").is_ok());
    }

    #[test]
    fn version_probe_negotiates_json_and_plain_text_content_type() {
        for (payload, expected_ct) in [
            ("0.2.0", "content-type: text/plain; charset=utf-8"),
            ("{\"version\":\"0.2.0\"}", "content-type: application/json; charset=utf-8"),
        ] {
            let probe = TcpListener::bind("127.0.0.1:0").expect("bind probe listener");
            let addr = probe.local_addr().expect("probe addr");
            drop(probe);
            let cancellation = orion_contracts::CancellationToken::new();
            let server_token = cancellation.clone();
            let config = crate::mux::ProbeConfig::default().with_version_json(payload);
            let server = std::thread::spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("rt");
                runtime.block_on(super::serve_admin_with_config(
                    addr,
                    server_token,
                    None,
                    Some(&config),
                ))
            });
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            let mut client = loop {
                match TcpStream::connect(addr) {
                    Ok(s) => break s,
                    Err(_) if std::time::Instant::now() < deadline => {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(err) => panic!("connect client: {err}"),
                }
            };
            client.write_all(b"GET /_version HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").expect("write");
            let mut out = Vec::new();
            client.read_to_end(&mut out).expect("read");
            let text = String::from_utf8_lossy(&out);
            assert!(text.starts_with("HTTP/1.1 200"), "200 ok: {text}");
            assert!(text.to_ascii_lowercase().contains(expected_ct), "expected {expected_ct} in {text}");
            cancellation.cancel();
            assert!(server.join().expect("join").is_ok());
        }
    }

    #[cfg(feature = "profiling")]
    #[test]
    fn profile_endpoint_serves_snapshot_only_behind_the_feature() {
        let probe = TcpListener::bind("127.0.0.1:0").expect("bind probe listener");
        let addr = probe.local_addr().expect("probe addr");
        drop(probe);
        let cancellation = orion_contracts::CancellationToken::new();
        let server_token = cancellation.clone();
        let server = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("rt");
            runtime.block_on(super::serve_admin(addr, server_token, None))
        });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut client = loop {
            match TcpStream::connect(addr) {
                Ok(s) => break s,
                Err(_) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(err) => panic!("connect client: {err}"),
            }
        };
        client
            .write_all(b"GET /_profile HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .expect("write");
        let mut out = Vec::new();
        client.read_to_end(&mut out).expect("read profile");
        let text = String::from_utf8_lossy(&out);
        assert!(text.starts_with("HTTP/1.1 200"), "profile snapshot served: {text:.120}");
        cancellation.cancel();
        assert!(server.join().expect("join").is_ok());
    }

    #[cfg(not(feature = "profiling"))]
    #[test]
    fn profile_endpoint_is_absent_without_the_feature() {
        let probe = TcpListener::bind("127.0.0.1:0").expect("bind probe listener");
        let addr = probe.local_addr().expect("probe addr");
        drop(probe);
        let cancellation = orion_contracts::CancellationToken::new();
        let server_token = cancellation.clone();
        let server = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("rt");
            runtime.block_on(super::serve_admin(addr, server_token, None))
        });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut client = loop {
            match TcpStream::connect(addr) {
                Ok(s) => break s,
                Err(_) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(err) => panic!("connect client: {err}"),
            }
        };
        client
            .write_all(b"GET /_profile HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .expect("write");
        let mut out = Vec::new();
        client.read_to_end(&mut out).expect("read profile");
        let text = String::from_utf8_lossy(&out);
        assert!(text.starts_with("HTTP/1.1 404"), "no profile surface without the feature: {text:.120}");
        cancellation.cancel();
        assert!(server.join().expect("join").is_ok());
    }
}
