//! Admin probe, metrics and profile response rendering.

use orion_contracts::CancellationToken;

use crate::http_metrics::metrics_body;
use crate::http_probe::probe_state;
use orion_mux::mux::ProtocolMux;

use super::{AdminRuntimeConfig, evaluate_registered_probe};

/// Minimum seconds between two profile captures on the admin listener.
pub(super) const PROFILE_COOLDOWN_SECS: u64 = 60;

/// Admin response triple: status, headers, body.
type AdminResponse = (u16, Vec<(String, String)>, Vec<u8>);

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
    if let Some(response) = render_pprof_route(request, runtime) {
        return response;
    }
    #[cfg(feature = "profiling")]
    {
        let profile_path = match config {
            Some(probe_config) => probe_config.path_for(orion_mux::mux::ProbeKind::Profile),
            None => Some("/_profile"),
        };
        if profile_path == Some(request.path.as_str()) {
            if !request.method.eq_ignore_ascii_case("GET") {
                let (status, body) = crate::profiling::render_profile_response(&request.method);
                return (status, Vec::new(), body);
            }
            let now_secs = crate::access_log::unix_ms_u64() / 1_000;
            let cooldown_secs = if runtime.profile_cooldown_secs == 0 { PROFILE_COOLDOWN_SECS } else { runtime.profile_cooldown_secs };
            let (previous, claimed) = match claim_profile_cooldown(runtime, now_secs, cooldown_secs) {
                Ok(pair) => pair,
                Err(rejection) => return rejection,
            };
            let (status, body) = crate::profiling::render_profile_response(&request.method);
            if status != 200 {
                rollback_profile_cooldown(runtime, claimed, previous);
            }
            return (status, Vec::new(), body);
        }
    }
    #[cfg(all(feature = "resilience", feature = "toml-config"))]
    if let Some(resp) = render_operational_config(request, runtime) {
        return resp;
    }
    if let Some((status, text)) = evaluate_registered_probe(
        &request.path,
        cancellation,
        &runtime.health_probes,
        runtime.health_probe_timeout_ms,
        config,
    )
    .await
    {
        return (status, Vec::new(), text.into_bytes());
    }
    if let Some(resp) = render_build_info_version(&request.path, config) {
        return resp;
    }
    match runtime.metrics.as_ref() {
        Some(health) if request.path == "/_metrics" => {
            let (status, body) = metrics_body(health, runtime.container.as_deref()).await;
            (status, Vec::new(), body)
        }
        _ => ProtocolMux::handle_admin_probe_configured(
            &request.path,
            probe_state(cancellation),
            orion_mux::mux::ProbeScope::Admin,
            config.unwrap_or(&orion_mux::mux::ProbeConfig::default()),
        )
        .map_or(
            (404, Vec::new(), b"{\"error\":\"not found\"}".to_vec()),
            |(status, text)| (status, Vec::new(), text.as_bytes().to_vec()),
        ),
    }
}

#[cfg(all(feature = "resilience", feature = "toml-config"))]
fn render_operational_config(
    request: &crate::http_server::HttpRequest,
    runtime: &AdminRuntimeConfig,
) -> Option<AdminResponse> {
    if request.path != "/_config" {
        return None;
    }
    let cfg = runtime
        .operational_gate
        .as_ref()
        .map(|gate| gate.config())
        .or_else(|| runtime.operational_config.clone())?;
    if !request.method.eq_ignore_ascii_case("GET") {
        return Some((405, Vec::new(), b"{\"error\":\"method not allowed\"}".to_vec()));
    }
    Some((
        200,
        vec![
            (String::from("content-type"), String::from("application/json")),
            (String::from("cache-control"), String::from("no-store")),
        ],
        cfg.render_effective_json().into_bytes(),
    ))
}

fn render_build_info_version(
    path: &str,
    config: Option<&orion_mux::mux::ProbeConfig>,
) -> Option<AdminResponse> {
    if path != "/_version" {
        return None;
    }
    let cfg = config?;
    if cfg.version_json().is_some() {
        return None;
    }
    let json = cfg.build_info_json()?;
    Some((
        200,
        vec![(String::from("content-type"), String::from("application/json"))],
        json.into_bytes(),
    ))
}

fn render_pprof_route(
    request: &crate::http_server::HttpRequest,
    runtime: &AdminRuntimeConfig,
) -> Option<AdminResponse> {
    let profiler = runtime.profiler.as_ref()?;
    let (base_path, query) = request.path.split_once('?').map_or((request.path.as_str(), ""), |(p, q)| (p, q));
    if !matches!(base_path, "/debug/pprof/" | "/debug/pprof/profile" | "/debug/pprof/flamegraph") {
        return None;
    }
    if !request.method.eq_ignore_ascii_case("GET") {
        return Some((405, Vec::new(), b"{\"error\":\"method not allowed\"}".to_vec()));
    }
    if base_path == "/debug/pprof/" {
        let body = b"<html><head><title>/debug/pprof/</title></head><body>/debug/pprof/profile?seconds=N (protobuf) /debug/pprof/flamegraph?seconds=N (svg)</body></html>".to_vec();
        return Some((200, vec![(String::from("content-type"), String::from("text/html"))], body));
    }
    let Some(seconds) = parse_pprof_seconds(query) else {
        return Some((400, Vec::new(), b"{\"error\":\"seconds must be 1..=30\"}".to_vec()));
    };
    let now_secs = crate::access_log::unix_ms_u64() / 1_000;
    let cooldown_secs = if runtime.profile_cooldown_secs == 0 { PROFILE_COOLDOWN_SECS } else { runtime.profile_cooldown_secs };
    let (previous, claimed) = match claim_profile_cooldown(runtime, now_secs, cooldown_secs) {
        Ok(pair) => pair,
        Err((status, headers, body)) => return Some((status, headers, body)),
    };
    let (format, content_type) = if base_path.ends_with("flamegraph") {
        (crate::profiling::ProfileFormat::Flamegraph, "image/svg+xml")
    } else {
        (crate::profiling::ProfileFormat::Protobuf, "application/octet-stream")
    };
    let captured = profiler.capture_profile(format, seconds);
    let response = if let Ok(body) = captured {
        (200, vec![(String::from("content-type"), String::from(content_type))], body)
    } else {
        rollback_profile_cooldown(runtime, claimed, previous);
        (500, Vec::new(), b"{\"error\":\"profile capture failed\"}".to_vec())
    };
    Some(response)
}

type ProfileRejection = (u16, Vec<(String, String)>, Vec<u8>);

fn claim_profile_cooldown(
    runtime: &crate::http_server::AdminRuntimeConfig,
    now_secs: u64,
    cooldown_secs: u64,
) -> Result<(u64, u64), ProfileRejection> {
    use std::sync::atomic::Ordering::SeqCst;
    let slot = &runtime.profile_last_capture_secs;
    let claimed = now_secs.max(1);
    let mut last = slot.load(SeqCst);
    loop {
        if last != 0 && now_secs.saturating_sub(last) < cooldown_secs {
            let remaining = cooldown_secs - now_secs.saturating_sub(last);
            return Err((
                429,
                vec![(String::from("retry-after"), remaining.to_string())],
                b"{\"error\":\"profile cooldown\"}".to_vec(),
            ));
        }
        match slot.compare_exchange_weak(last, claimed, SeqCst, SeqCst) {
            Ok(_) => return Ok((last, claimed)),
            Err(actual) => last = actual,
        }
    }
}

fn rollback_profile_cooldown(
    runtime: &crate::http_server::AdminRuntimeConfig,
    claimed: u64,
    previous: u64,
) {
    let _ = runtime.profile_last_capture_secs.compare_exchange(
        claimed,
        previous,
        std::sync::atomic::Ordering::SeqCst,
        std::sync::atomic::Ordering::SeqCst,
    );
}

/// Parses the `seconds` query value for pprof captures (default 1, range 1..=30).
fn parse_pprof_seconds(query: &str) -> Option<u32> {
    let Some(raw) = query.split('&').find_map(|pair| pair.strip_prefix("seconds=")) else { return Some(1) };
    let seconds: u32 = raw.parse().ok()?;
    (1..=30).contains(&seconds).then_some(seconds)
}
