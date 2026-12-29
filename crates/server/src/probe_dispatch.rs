//! Probe-path dispatch for registered-indicator, mux, and Kubernetes probes.

use std::collections::BTreeMap;

use orion_contracts::{CancellationToken, DomainError};

#[cfg(feature = "resilience")]
use crate::access_log::{LogCapture, elapsed_ms};
#[cfg(feature = "resilience")]
use crate::http_io::ConnectionDisposition;
#[cfg(feature = "resilience")]
use crate::http_server::HttpRequest;
#[cfg(feature = "resilience")]
use crate::http_targets::ConnectionTargets;
#[cfg(feature = "resilience")]
use crate::route_policies::HttpsPolicy;

use super::probe_state;

/// Serves registered-indicator probes, mux admin probes, and Kubernetes probes.
pub(crate) async fn dispatch_probe_paths(
    path: &str,
    policies: &crate::route_policies::RoutePolicies,
    cancellation: &CancellationToken,
) -> Option<Result<(u16, Vec<u8>, BTreeMap<String, String>), DomainError>> {
    #[cfg(feature = "resilience")]
    if path == "/readyz" && !policies.health_probes.0.is_empty() {
        // Combined readiness: the static kube gate decides first (a
        // not-yet-started instance stays unready even with healthy
        // indicators); only then do registered indicators aggregate.
        if let Some(probes) = policies.kube_probes.as_ref() {
            let ready = probes.ready_response();
            if ready.status != 200 {
                return Some(Ok((ready.status, ready.payload, ready.metadata)));
            }
        }
        if cancellation.is_cancelled() {
            return Some(Ok((503, b"draining".to_vec(), BTreeMap::new())));
        }
        let refs: Vec<(&str, &dyn orion_contracts::HealthProbe)> = policies
            .health_probes
            .0
            .iter()
            .map(|(name, indicator)| -> (&str, &dyn orion_contracts::HealthProbe) {
                (name.as_str(), &**indicator)
            })
            .collect();
        let budget_ms = if policies.health_probe_timeout_ms == 0 {
            crate::http_probe::DEFAULT_HEALTH_PROBE_TIMEOUT_MS
        } else {
            policies.health_probe_timeout_ms
        };
        let (status, text) = crate::http_probe::readiness_report_indicators(&refs, budget_ms).await;
        return Some(Ok((status, text.into_bytes(), BTreeMap::new())));
    }
    #[cfg(feature = "resilience")]
    if let Some((status, text)) = crate::http_server::evaluate_registered_probe(
        path,
        cancellation,
        &policies.health_probes,
        policies.health_probe_timeout_ms,
        None,
    )
    .await
    {
        return Some(Ok((status, text.into_bytes(), BTreeMap::new())));
    }
    if let Some((status, text)) = orion_mux::mux::ProtocolMux::handle_admin_probe(path, probe_state(cancellation)) {
        return Some(Ok((status, text.as_bytes().to_vec(), BTreeMap::new())));
    }
    let probes = policies.kube_probes.as_ref()?;
    let out = match path {
        "/startupz" => probes.startup_response(),
        "/livez" | "/healthz" => probes.live_response(),
        "/readyz" => probes.ready_response(),
        _ => return None,
    };
    Some(Ok((out.status, out.payload, out.metadata)))
}

/// Returns the static probe response for an eligible fast-path request.
///
/// Eligibility is deliberately narrow: Kubernetes probes must be configured
/// (the existing opt-in), the method must be `GET` on HTTP/1.x, the parsed
/// body must be empty, and neither `Transfer-Encoding` nor `Upgrade` may be
/// present; CORS-shaped requests (`Origin` or
/// `Access-Control-Request-Method`) also keep the full path. Any other
/// request returns `None` and keeps the full dispatch
/// path, so request hooks, sanitization, admission, dispatch isolation,
/// correlation headers, spans, and the invoker are only bypassed for these
/// exact lifecycle probes when the consumer opted in via
/// `with_kube_probes`. HTTPS-required policies over cleartext and declared
/// redirects for the path also keep the full path (see
/// `try_handle_fast_probe`).
#[cfg(feature = "resilience")]
pub(crate) fn fast_get_probe_response(
    request: &HttpRequest,
    policies: &crate::route_policies::RoutePolicies,
) -> Option<(u16, &'static [u8], BTreeMap<String, String>)> {
    if request.method != "GET" || request.is_http2 || !request.body.is_empty() {
        return None;
    }
    if request.headers.contains_key("transfer-encoding") || request.headers.contains_key("upgrade") {
        return None;
    }
    if cors_shaped_request(&request.headers) {
        return None;
    }
    if request.path == "/readyz" && !policies.health_probes.0.is_empty() {
        return None;
    }
    let probes = policies.kube_probes.as_ref()?;
    if probes.format_json() {
        return None;
    }
    let (status, body) = probes.fast_probe_parts(&request.path)?;
    let mut metadata = BTreeMap::new();
    metadata.insert(String::from("content-type"), String::from("text/plain"));
    Some((status, body, metadata))
}

/// Single-entry cache of one fully rendered fast-probe response.
///
/// The entry expires after one second from render time, keeping the
/// rendered `Date` header within one second of freshness.
#[cfg(feature = "resilience")]
struct CachedProbeHead {
    key: u64,
    expires: std::time::Instant,
    bytes: std::sync::Arc<[u8]>,
}

#[cfg(feature = "resilience")]
static PROBE_HEAD_CACHE: std::sync::Mutex<Option<CachedProbeHead>> = std::sync::Mutex::new(None);

#[cfg(feature = "resilience")]
fn probe_cache_key(
    status: u16,
    body: &[u8],
    security: crate::http_version::TransportSecurity,
    header_case: crate::server_config::HeaderCasePolicy,
    disposition: ConnectionDisposition,
) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut mix = |value: u64| {
        hash ^= value;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    };
    mix(u64::from(status));
    for byte in body {
        mix(u64::from(*byte));
    }
    mix(u64::try_from(body.len()).unwrap_or(u64::MAX));
    mix(match security {
        crate::http_version::TransportSecurity::Plain => 1,
        crate::http_version::TransportSecurity::Tls => 2,
    });
    mix(match header_case {
        crate::server_config::HeaderCasePolicy::Lowercase => 1,
        crate::server_config::HeaderCasePolicy::Title => 2,
    });
    mix(match disposition {
        ConnectionDisposition::KeepAlive => 1,
        ConnectionDisposition::Close => 2,
    });
    hash
}

/// Returns the cached fully rendered probe response for this key,
/// rendering it through the generic head formatter on a miss.
#[cfg(feature = "resilience")]
fn cached_probe_response(
    status: u16,
    body: &[u8],
    security: crate::http_version::TransportSecurity,
    header_case: crate::server_config::HeaderCasePolicy,
    disposition: ConnectionDisposition,
) -> std::sync::Arc<[u8]> {
    let key = probe_cache_key(status, body, security, header_case, disposition);
    let now = std::time::Instant::now();
    {
        let cache = PROBE_HEAD_CACHE.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(hit) = cache.as_ref()
            && hit.key == key
            && hit.expires > now
        {
            return std::sync::Arc::clone(&hit.bytes);
        }
    }
    let extra = BTreeMap::from([(String::from("content-type"), String::from("text/plain"))]);
    let head = crate::http_io::format_response_head_styled(
        status,
        Some(body.len()),
        &extra,
        security,
        disposition,
        crate::http_io::ResponseVersion::Http11,
        header_case,
        crate::http_io::ResponseBodyMode::Normal,
        crate::http_io::write::SecurityHeaderDefaults::Enabled,
    );
    let mut bytes = head.into_bytes();
    bytes.extend_from_slice(body);
    let rendered: std::sync::Arc<[u8]> = std::sync::Arc::from(bytes);
    let mut cache = PROBE_HEAD_CACHE.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    *cache = Some(CachedProbeHead {
        key,
        expires: now + std::time::Duration::from_secs(1),
        bytes: std::sync::Arc::clone(&rendered),
    });
    rendered
}

/// Writes pre-rendered probe bytes under one shared deadline.
#[cfg(feature = "resilience")]
async fn write_pre_rendered_probe<S>(
    stream: &mut S,
    bytes: &[u8],
    timeouts: crate::server_config::ServerTimeouts,
    disposition: ConnectionDisposition,
) -> Result<(), orion_contracts::DomainError>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt as _;

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(timeouts.write_chunk_ms.max(1));
    let phase = std::sync::atomic::AtomicU8::new(0);
    let operation = async {
        stream.write_all(bytes).await.map_err(|_err| crate::http_dispatch::internal("write failed"))?;
        match disposition {
            ConnectionDisposition::KeepAlive => {
                phase.store(1, std::sync::atomic::Ordering::Relaxed);
                stream.flush().await.map_err(|_err| crate::http_dispatch::internal("flush failed"))?;
            }
            ConnectionDisposition::Close => {
                phase.store(2, std::sync::atomic::Ordering::Relaxed);
                stream.shutdown().await.map_err(|_err| crate::http_dispatch::internal("shutdown failed"))?;
            }
        }
        Ok::<(), orion_contracts::DomainError>(())
    };
    tokio::time::timeout_at(deadline, operation).await.map_err(|_elapsed| {
        crate::http_dispatch::internal(match phase.load(std::sync::atomic::Ordering::Relaxed) {
            1 => "flush timeout",
            2 => "shutdown timeout",
            _ => "write timeout",
        })
    })??;
    Ok(())
}

/// Answers an eligible probe directly on the connection, skipping request
/// hooks, sanitization, admission, dispatch isolation, and the invoker.
///
/// Eligibility is decided by [`fast_get_probe_response`]; this wrapper adds
/// the transport-level exclusions: HTTPS-required policies over cleartext
/// and paths matched by a declared redirect keep the full dispatch path so
/// enforcement and redirects stay authoritative. A configured access log
/// still receives one captured entry; spans and correlation headers are not
/// emitted for fast-path probes. Returns `None` when the full path must run.
#[cfg(feature = "resilience")]
#[expect(clippy::too_many_arguments, reason = "fast probe carries stream, targets, timing and connection seed")]
pub(crate) async fn try_handle_fast_probe<S>(
    stream: &mut S,
    request: &HttpRequest,
    targets: &ConnectionTargets,
    request_count: usize,
    log_capture: Option<&LogCapture>,
    started: std::time::Instant,
    connection_started: std::time::Instant,
    conn_seed: u64,
) -> Option<ConnectionDisposition>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    if targets.policies.https_policy == HttpsPolicy::Required
        && targets.transport_security == crate::http_version::TransportSecurity::Plain
    {
        return None;
    }
    #[cfg(feature = "rest")]
    if targets.policies.redirects.response_for_method(&request.path, &request.method).is_some() {
        return None;
    }
    if targets.policies.security_headers.is_some() {
        return None;
    }
    let (status, body, _extra) = crate::http_probe::fast_get_probe_response(request, &targets.policies)?;
    let requested = crate::http_conn::compute_disposition(request, request_count, &targets.cancellation, targets.policies.http_limits.max_keepalive_requests);
    let requested = if targets.policies.connection_lifetime.is_expired_for(connection_started.elapsed(), conn_seed) {
        ConnectionDisposition::Close
    } else {
        requested
    };
    let rendered = cached_probe_response(
        status,
        body,
        targets.transport_security,
        targets.policies.header_case,
        requested,
    );
    let written = write_pre_rendered_probe(stream, &rendered, targets.policies.timeouts, requested).await;
    if let Some(runtime) = &targets.policies.access_log {
        runtime.emit_captured(
            log_capture,
            status,
            elapsed_ms(started),
            u64::try_from(body.len()).unwrap_or(u64::MAX),
            None,
        );
    }
    Some(if written.is_ok() { requested } else { ConnectionDisposition::Close })
}

/// Answers eligible fast-path exchanges (probes or declared `GET` redirects) directly on the connection.
#[cfg(feature = "resilience")]
#[expect(clippy::too_many_arguments, reason = "fast exchange carries stream, targets, timing, version, seed and scratch")]
pub(crate) async fn try_handle_fast_exchange<S>(
    stream: &mut S,
    request: &HttpRequest,
    targets: &ConnectionTargets,
    request_count: usize,
    log_capture: Option<&LogCapture>,
    started: std::time::Instant,
    connection_started: std::time::Instant,
    conn_seed: u64,
    response_version: crate::http_io::ResponseVersion,
    head_scratch: &mut String,
) -> Option<ConnectionDisposition>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    if response_version == crate::http_io::ResponseVersion::Http10 {
        return None;
    }
    if let Some(disposition) = try_handle_fast_probe(
        stream, request, targets, request_count, log_capture, started, connection_started, conn_seed,
    )
    .await
    {
        return Some(disposition);
    }
    #[cfg(feature = "rest")]
    if let Some(disposition) = try_handle_fast_redirect(
        stream, request, targets, request_count, log_capture, started, connection_started, conn_seed, head_scratch,
    )
    .await
    {
        return Some(disposition);
    }
    let _ = head_scratch;
    None
}

/// Answers a declared `GET` redirect directly on the connection without spawning a dispatch task.
#[cfg(all(feature = "resilience", feature = "rest"))]
#[expect(clippy::too_many_arguments, reason = "fast redirect shares stream, targets, timing, seed and scratch")]
async fn try_handle_fast_redirect<S>(
    stream: &mut S,
    request: &HttpRequest,
    targets: &ConnectionTargets,
    request_count: usize,
    log_capture: Option<&LogCapture>,
    started: std::time::Instant,
    connection_started: std::time::Instant,
    conn_seed: u64,
    head_scratch: &mut String,
) -> Option<ConnectionDisposition>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    if request.is_http2
        || request.method != "GET"
        || !request.body.is_empty()
        || cors_shaped_request(&request.headers)
        || request.headers.contains_key("transfer-encoding")
        || request.headers.contains_key("upgrade")
        || targets.hooks.is_some()
        || targets.policies.security_headers.is_some()
        || targets.policies.ip_filter.is_some()
        || !targets.policies.rewrites.is_empty()
        || targets.policies.writer.server_header.is_some()
        || (targets.policies.https_policy == HttpsPolicy::Required
            && targets.transport_security == crate::http_version::TransportSecurity::Plain)
    {
        return None;
    }
    let (status, extra, body) = targets.policies.redirects.response_for_method(&request.path, &request.method)?;
    let requested = crate::http_conn::compute_disposition(
        request,
        request_count,
        &targets.cancellation,
        targets.policies.http_limits.max_keepalive_requests,
    );
    let requested = if targets.policies.connection_lifetime.is_expired_for(connection_started.elapsed(), conn_seed) {
        ConnectionDisposition::Close
    } else {
        requested
    };
    let options = crate::http_io::ResponseWriteOptions {
        suppress_default_security_headers: if targets.policies.writer.suppress_default_security_headers {
            crate::http_io::write::SecurityHeaderDefaults::Suppressed
        } else {
            crate::http_io::write::SecurityHeaderDefaults::Enabled
        },
        security: targets.transport_security,
        timeouts: targets.policies.timeouts,
        disposition: requested,
        version: crate::http_io::ResponseVersion::Http11,
        header_case: targets.policies.header_case,
        body_mode: crate::http_io::ResponseBodyMode::Normal,
        omit_date: targets.policies.writer.no_default_date,
        omit_default_content_type: targets.policies.writer.no_default_content_type,
    };
    let extra_map: BTreeMap<String, String> = extra.into_iter().collect();
    let written = crate::http_io::write_response_with_version_scratch(
        stream, status, &body, &extra_map, options, head_scratch,
    )
    .await;
    crate::http_conn::trim_head_scratch(head_scratch);
    if let Some(runtime) = &targets.policies.access_log {
        runtime.emit_captured(
            log_capture,
            status,
            elapsed_ms(started),
            u64::try_from(body.len()).unwrap_or(u64::MAX),
            None,
        );
    }
    Some(if written.is_ok() { requested } else { ConnectionDisposition::Close })
}

/// Returns `true` when the request carries CORS negotiation headers
/// (`Origin` or `Access-Control-Request-Method`). Such requests keep
/// the full CORS path and never receive a bare probe response, on
/// either the fast or the slow probe dispatch.
#[must_use]
pub(crate) fn cors_shaped_request(headers: &BTreeMap<String, String>) -> bool {
    headers.keys().any(|name| {
        name.eq_ignore_ascii_case("origin")
            || name.eq_ignore_ascii_case("access-control-request-method")
    })
}

/// Returns `true` for probe paths exempt from load shedding.
pub(crate) fn is_probe_path(path: &str) -> bool {
    matches!(
        path,
        "/startupz"
            | "/livez"
            | "/healthz"
            | "/readyz"
            | "/_startup"
            | "/_live"
            | "/_ready"
            | "/_health"
            | "/_ping"
            | "/_liveness"
            | "/_readiness"
    )
}

#[cfg(all(test, feature = "resilience"))]
#[path = "probe_dispatch_fast_tests.rs"]
mod fast_path_tests;
#[cfg(all(test, feature = "resilience"))]
#[path = "probe_dispatch_readyz_tests.rs"]
mod readyz_tests;
