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
    if let Some((status, text)) =
        crate::http_server::evaluate_registered_probe(path, cancellation, &policies.health_probes).await
    {
        return Some(Ok((status, text.into_bytes(), BTreeMap::new())));
    }
    if let Some((status, text)) = crate::mux::ProtocolMux::handle_admin_probe(path, probe_state(cancellation)) {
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
/// present. Any other request returns `None` and keeps the full dispatch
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
    let probes = policies.kube_probes.as_ref()?;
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
pub(crate) async fn try_handle_fast_probe<S>(
    stream: &mut S,
    request: &HttpRequest,
    targets: &ConnectionTargets,
    request_count: usize,
    log_capture: Option<&LogCapture>,
    started: std::time::Instant,
    connection_started: std::time::Instant,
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
    if targets.policies.redirects.response_for(&request.path).is_some() {
        return None;
    }
    let (status, body, _extra) = crate::http_probe::fast_get_probe_response(request, &targets.policies)?;
    let requested = crate::http_conn::compute_disposition(request, request_count, &targets.cancellation);
    let requested = crate::http_conn::apply_connection_lifetime(
        requested,
        connection_started.elapsed(),
        targets.policies.connection_lifetime,
    );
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
mod fast_path_tests {
    use super::*;
    use crate::probe_state::KubeProbeState;
    use std::collections::BTreeMap;
    use std::sync::Arc;

    fn request(method: &str, path: &str, body: &[u8], headers: &[(&str, &str)]) -> HttpRequest {
        HttpRequest {
            method: method.to_owned(),
            path: path.to_owned(),
            headers: headers
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect::<BTreeMap<String, String>>(),
            body: body.to_vec(),
            is_http2: false,
        }
    }

    fn policies_with_probes() -> crate::route_policies::RoutePolicies {
        crate::route_policies::RoutePolicies {
            kube_probes: Some(Arc::new(KubeProbeState::new())),
            ..crate::route_policies::RoutePolicies::default()
        }
    }

    #[test]
    fn fast_probe_write_honors_the_configured_header_casing() {
        tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime").block_on(async {
            let mut policies = policies_with_probes();
            policies.header_case = crate::server_config::HeaderCasePolicy::Title;
            let targets = crate::http_targets::ConnectionTargets {
                mux: Arc::new(crate::mux::ProtocolMux::new()),
                invoker: Arc::new(crate::harness_stub::StubInvoker::new(orion_contracts::OperationOutput { status: 200, payload: Vec::new(), metadata: BTreeMap::new() })),
                factory: Arc::new(crate::pipeline::Pipeline::new),
                admission: None,
                policies,
                cancellation: orion_contracts::CancellationToken::new(),
                hooks: None,
                transport_security: crate::http_version::TransportSecurity::Plain,
                peer_credentials: None,
            };
            // invoker slot only needs a value; the fast path never calls it.
            let req = request("GET", "/livez", b"", &[]);
            let (client, mut server) = tokio::io::duplex(4_096);
            let mut client = client;
            let outcome = try_handle_fast_probe(&mut server, &req, &targets, 1, None, std::time::Instant::now(), std::time::Instant::now()).await;
            assert!(outcome.is_some(), "fast probe handled");
            drop(server);
            let mut bytes = Vec::new();
            tokio::io::AsyncReadExt::read_to_end(&mut client, &mut bytes).await.expect("drain probe response");
            let text = String::from_utf8_lossy(&bytes);
            assert!(text.contains("Content-Type:"), "title casing reaches the probe fast path: {text}");
            assert!(!text.contains("content-type:"), "lowercase leaks nowhere: {text}");
        });
    }

    #[test]
    fn fast_path_accepts_only_bare_get_probes_with_configured_state() {
        let policies = policies_with_probes();
        let live = request("GET", "/livez", b"", &[]);
        let out = fast_get_probe_response(&live, &policies).expect("live probe takes the fast path");
        assert_eq!(out.0, 200, "live probe status");
        assert_eq!(out.1, b"alive", "live probe payload");
        assert!(
            fast_get_probe_response(&request("GET", "/livez", b"x", &[]), &policies).is_none(),
            "a probe with a body must keep the full path"
        );
        assert!(
            fast_get_probe_response(
                &request("GET", "/livez", b"", &[("transfer-encoding", "chunked")]),
                &policies
            )
            .is_none(),
            "a chunked probe must keep the full path"
        );
        assert!(
            fast_get_probe_response(
                &request("GET", "/livez", b"", &[("upgrade", "websocket")]),
                &policies
            )
            .is_none(),
            "an upgrade-shaped probe must keep the full path"
        );
        assert!(
            fast_get_probe_response(&request("HEAD", "/livez", b"", &[]), &policies).is_none(),
            "HEAD probes keep the full path"
        );
        assert!(
            fast_get_probe_response(&request("GET", "/other", b"", &[]), &policies).is_none(),
            "non-probe paths keep the full path"
        );
        assert!(
            fast_get_probe_response(&live, &crate::route_policies::RoutePolicies::default()).is_none(),
            "without configured probes the invoker keeps receiving /livez"
        );
    }

    #[test]
    fn cached_probe_response_matches_the_generic_renderer() {
        use crate::http_io::ConnectionDisposition;
        use crate::http_version::TransportSecurity;
        use crate::server_config::HeaderCasePolicy;

        let extra = BTreeMap::from([(String::from("content-type"), String::from("text/plain"))]);
        for (status, body) in [(200_u16, b"alive".as_slice()), (503_u16, b"unhealthy".as_slice())] {
            let expected_head = crate::http_io::format_response_head_styled(
                status,
                Some(body.len()),
                &extra,
                TransportSecurity::Plain,
                ConnectionDisposition::KeepAlive,
                crate::http_io::ResponseVersion::Http11,
                HeaderCasePolicy::Lowercase,
                crate::http_io::ResponseBodyMode::Normal,
            );
            let mut expected = expected_head.into_bytes();
            expected.extend_from_slice(body);
            let rendered = cached_probe_response(
                status,
                body,
                TransportSecurity::Plain,
                HeaderCasePolicy::Lowercase,
                ConnectionDisposition::KeepAlive,
            );
            assert_eq!(rendered[..], expected[..], "pre-rendered bytes equal the generic head plus body");
            let again = cached_probe_response(
                status,
                body,
                TransportSecurity::Plain,
                HeaderCasePolicy::Lowercase,
                ConnectionDisposition::KeepAlive,
            );
            assert!(std::sync::Arc::ptr_eq(&rendered, &again), "second call hits the cache entry");
        }
        for (security, casing, disposition) in [
            (TransportSecurity::Tls, HeaderCasePolicy::Title, ConnectionDisposition::Close),
            (TransportSecurity::Tls, HeaderCasePolicy::Lowercase, ConnectionDisposition::KeepAlive),
        ] {
            let body = b"alive".as_slice();
            let expected_head = crate::http_io::format_response_head_styled(
                200,
                Some(body.len()),
                &extra,
                security,
                disposition,
                crate::http_io::ResponseVersion::Http11,
                casing,
                crate::http_io::ResponseBodyMode::Normal,
            );
            let mut expected = expected_head.into_bytes();
            expected.extend_from_slice(body);
            let rendered = cached_probe_response(200, body, security, casing, disposition);
            assert_eq!(rendered[..], expected[..], "variant {security:?}/{casing:?}/{disposition:?} matches the generic renderer");
        }
    }
}
