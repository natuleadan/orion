//! Dedicated bounded concurrent HTTP listener for admin probes and metrics.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use orion_contracts::{CancellationToken, DomainError};
use tokio::net::TcpListener;

use crate::admission::ConnectionAdmission;
use crate::http_dispatch::{error_body, internal};
use crate::http_metrics::metrics_body;
use crate::http_probe::{liveness_report_indicators, probe_state, readiness_report_indicators};
use crate::http_server::{read_request, wait_cancelled, write_response};
use crate::mux::ProtocolMux;
use crate::route_policies::RegisteredHealthProbes;

const ADMIN_MAX_CONNECTIONS: usize = 64;
const ADMIN_READ_TIMEOUT: Duration = Duration::from_secs(5);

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
            health_probes: RegisteredHealthProbes::default(),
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
    let config = Arc::new(runtime.probe_config.unwrap_or_default());
    let admission = ConnectionAdmission::new(ADMIN_MAX_CONNECTIONS, ADMIN_MAX_CONNECTIONS);
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|_err| internal("admin bind failed"))?;
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (mut stream, _) = accepted.map_err(|_err| internal("admin accept failed"))?;
                let conn_guard = match admission.accept() {
                    Ok(guard) => guard,
                    Err(err) => {
                        let body = error_body(&err);
                        let _ = write_response(&mut stream, err.kind().http_status(), &body, &BTreeMap::from([(String::from("content-type"), String::from("application/problem+json"))])).await;
                        continue;
                    }
                };
                let metrics = runtime.metrics.clone();
                let config = Arc::clone(&config);
                let registry = runtime.registry.clone();
                let slo = runtime.slo;
                let span_runtime = runtime.span_runtime.clone();
                let indicators = runtime.health_probes.clone();
                let cancellation = cancellation.clone();
                tokio::spawn(async move {
                    let _guard = conn_guard;
                    let per_conn = AdminRuntimeConfig {
                        metrics,
                        probe_config: Some((*config).clone()),
                        registry,
                        slo,
                        span_runtime,
                        health_probes: indicators,
                    };
                    handle_admin_connection(stream, &per_conn, &cancellation).await;
                });
            }
            () = wait_cancelled(&cancellation) => return Ok(()),
        }
    }
}

async fn handle_admin_connection(
    mut stream: tokio::net::TcpStream,
    runtime: &AdminRuntimeConfig,
    cancellation: &CancellationToken,
) {
    let config = runtime.probe_config.as_ref();
    let request = match tokio::time::timeout(ADMIN_READ_TIMEOUT, read_request(&mut stream)).await {
        Ok(Ok(request)) => request,
        Ok(Err(err)) => {
            let body = error_body(&err);
            let _ = write_response(&mut stream, err.kind().http_status(), &body, &BTreeMap::from([(String::from("content-type"), String::from("application/problem+json"))])).await;
            return;
        }
        Err(_) => {
            let err = internal("admin read timeout");
            let body = error_body(&err);
            let _ = write_response(&mut stream, 504, &body, &BTreeMap::from([(String::from("content-type"), String::from("application/problem+json"))])).await;
            return;
        }
    };
    let response = if request.path == "/metrics" && request.method == "GET" {
        let (status, mut body) = crate::http_metrics::prometheus_body_with(runtime.registry.as_deref(), runtime.slo);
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
        (status, body)
    } else if request.path == "/metrics" {
        (405, b"{\"error\":\"method not allowed\"}".to_vec())
    } else if let Some((status, text)) =
        evaluate_registered_probe(&request.path, cancellation, &runtime.health_probes).await
    {
        (status, text.into_bytes())
    } else {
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
    };
    let mut extra = BTreeMap::new();
    if request.path == "/metrics" && request.method == "GET" {
        extra.insert(
            String::from("content-type"),
            String::from("text/plain; version=0.0.4; charset=utf-8"),
        );
    } else if request.path == "/metrics" {
        extra.insert(String::from("allow"), String::from("GET"));
    }
    let _ = write_response(&mut stream, response.0, &response.1, &extra).await;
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
}
