//! Admin probe, metrics and profile response rendering.

use orion_contracts::CancellationToken;

use crate::http_metrics::metrics_body;
use crate::http_probe::probe_state;
use crate::mux::ProtocolMux;

use super::{AdminRuntimeConfig, evaluate_registered_probe};

pub(super) async fn render_admin_response(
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

