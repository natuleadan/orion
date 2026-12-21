//! Admin probe, metrics and profile response rendering.

use orion_contracts::CancellationToken;

use crate::http_metrics::metrics_body;
use crate::http_probe::probe_state;
use crate::mux::ProtocolMux;

use super::{AdminRuntimeConfig, evaluate_registered_probe};

/// Minimum seconds between two profile captures on the admin listener.
pub(super) const PROFILE_COOLDOWN_SECS: u64 = 60;

pub(super) async fn render_admin_response(
    request: &crate::http_server::HttpRequest,
    runtime: &AdminRuntimeConfig,
    cancellation: &CancellationToken,
) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let config = runtime.probe_config.as_ref();
    if request.path == "/metrics" && request.method == "GET" {
        let (status, mut body) =
            crate::http_metrics::prometheus_body_with(runtime.registry.as_deref(), runtime.slo, runtime.started_at);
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
        if let Some(reporter) = runtime.stats_reporter.as_ref() {
            body.extend_from_slice(reporter.render().as_bytes());
        }
        return (status, Vec::new(), body);
    }
    if request.path == "/metrics" {
        return (405, Vec::new(), b"{\"error\":\"method not allowed\"}".to_vec());
    }
    #[cfg(feature = "profiling")]
    {
        let profile_path = match config {
            Some(probe_config) => probe_config.path_for(crate::mux::ProbeKind::Profile),
            None => Some("/_profile"),
        };
        if profile_path == Some(request.path.as_str()) {
            if !request.method.eq_ignore_ascii_case("GET") {
                let (status, body) = crate::profiling::render_profile_response(&request.method);
                return (status, Vec::new(), body);
            }
            let now_secs = crate::access_log::unix_ms_u64() / 1_000;
            let last = runtime.profile_last_capture_secs.load(std::sync::atomic::Ordering::SeqCst);
            if last != 0 && now_secs.saturating_sub(last) < PROFILE_COOLDOWN_SECS {
                let remaining = PROFILE_COOLDOWN_SECS - now_secs.saturating_sub(last);
                return (
                    429,
                    vec![(String::from("retry-after"), remaining.to_string())],
                    b"{\"error\":\"profile cooldown\"}".to_vec(),
                );
            }
            runtime
                .profile_last_capture_secs
                .store(now_secs, std::sync::atomic::Ordering::SeqCst);
            let (status, body) = crate::profiling::render_profile_response(&request.method);
            return (status, Vec::new(), body);
        }
    }
    #[cfg(all(feature = "resilience", feature = "toml-config"))]
    if request.path == "/_config" {
        let source = runtime
            .operational_gate
            .as_ref()
            .map(|gate| gate.config())
            .or_else(|| runtime.operational_config.clone());
        if let Some(cfg) = source {
            if !request.method.eq_ignore_ascii_case("GET") {
                return (405, Vec::new(), b"{\"error\":\"method not allowed\"}".to_vec());
            }
            return (
                200,
                vec![
                    (String::from("content-type"), String::from("application/json")),
                    (String::from("cache-control"), String::from("no-store")),
                ],
                cfg.render_effective_json().into_bytes(),
            );
        }
    }
    if let Some((status, text)) =
        evaluate_registered_probe(&request.path, cancellation, &runtime.health_probes).await
    {
        return (status, Vec::new(), text.into_bytes());
    }
    match runtime.metrics.as_ref() {
        Some(health) if request.path == "/_metrics" => {
            let (status, body) = metrics_body(health).await;
            (status, Vec::new(), body)
        }
        _ => ProtocolMux::handle_admin_probe_configured(
            &request.path,
            probe_state(cancellation),
            crate::mux::ProbeScope::Admin,
            config.unwrap_or(&crate::mux::ProbeConfig::default()),
        )
        .map_or(
            (404, Vec::new(), b"{\"error\":\"not found\"}".to_vec()),
            |(status, text)| (status, Vec::new(), text.as_bytes().to_vec()),
        ),
    }
}
