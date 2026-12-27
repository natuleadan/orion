//! Connection dispatch: trust resolution, sanitization and pipeline fan-out.
//!
//! Owns everything between the accept loop and the operation pipeline:
//! proxy trust, client-IP resolution, `traceparent` parsing, inbound
//! sanitization, isolated dispatch and response error bodies.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use orion_contracts::{
    CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind, OperationCall,
    OperationInvoker, PeerCredentials, ProjectionRole, ReadConsistency, TenantScope, Uuid,
};
use orion_security::ProxyTrust;
use crate::header_sanitize::sanitize_inbound_map;
use crate::http_server::HttpRequest;
#[path = "http_finish.rs"]
mod finish_impl;
pub(crate) use finish_impl::finish_connection;
use crate::http_targets::ConnectionTargets;
use orion_mux::http_util::fnv_digest;
use orion_mux::mux::{DetectedProtocol, ProtocolMux, sniff_preface};
use crate::pipeline::{Pipeline, PipelineRequest};
use crate::request_hooks::dispatch_with_hooks_tracked;
use crate::proxy_trust::trusted_cidrs;
use crate::route_policies::RoutePolicies;

/// Walks the forwarded chain from the nearest hop outward, stopping at the first address that is not a trusted proxy.
#[cfg(test)]
pub(crate) fn effective_client_ip(
    peer: SocketAddr,
    request: &HttpRequest,
    cidrs: &orion_security::TrustedCidrs,
    header_name: &str,
) -> String {
    effective_client_ip_trusted(peer, request, cidrs, header_name, TrustedUds::Standard)
}

/// Parses a W3C `traceparent` header into a trace ID, if valid.
///
/// Delegates to the contracts-owned parser so the header has a single owner;
/// the span half is ignored on this path today.
pub(crate) fn parse_traceparent(header: Option<&str>) -> Option<Uuid> {
    Some(Uuid::from_bytes(orion_contracts::TraceContext::parse_traceparent(header?)?.trace_id))
}


/// Strips spoofable identity/proxy headers for untrusted peers. Trusted
/// proxies keep their headers so `X-Forwarded-For` survives for client-IP
/// resolution downstream.
pub(crate) fn sanitize_inbound(request: &mut HttpRequest, peer: SocketAddr, policies: &RoutePolicies) -> Result<(), DomainError> {
    let trust = if crate::proxy_trust::peer_is_trusted(peer, policies) { ProxyTrust::Trusted } else { ProxyTrust::Untrusted };
    if trust == ProxyTrust::Untrusted {
        let custom = crate::proxy_trust::proxy_header_name(policies);
        if !custom.eq_ignore_ascii_case("x-forwarded-for") {
            request.headers.remove(custom);
        }
    }
    if let Err(error) = sanitize_inbound_map(&mut request.headers, trust) {
        // Match the previous take-and-abandon flow: a rejected request
        // carries no headers into downstream logging.
        request.headers.clear();
        return Err(error);
    }
    // Early-data gate: the header only survives stripping for trusted
    // peers, so its presence here means a trusted terminator marked this
    // request 0-RTT. Replayable early data may only carry safe methods.
    if trust == ProxyTrust::Trusted
        && request.headers.get("early-data").is_some_and(|v| v.trim() == "1")
        && !request.method.eq_ignore_ascii_case("GET")
        && !request.method.eq_ignore_ascii_case("HEAD")
    {
        return Err(DomainError::new(
            orion_contracts::ErrorKind::TooEarly,
            "TOO_EARLY",
            "early data rejected for non-safe method",
        ));
    }
    Ok(())
}

/// Dispatches one request on an isolated task: a panicking hook or handler
/// resolves to `500` on this socket instead of tearing down the listener.
/// Transport-level request budget for one request: `None` when the request
/// is exempt (WebSocket upgrade, SSE accept, or a declared exempt prefix);
/// otherwise the configured global request timeout.
pub(crate) fn transport_request_budget_ms(policies: &RoutePolicies, request: &HttpRequest) -> Option<u64> {
    let upgrade = request
        .headers
        .get("upgrade")
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("websocket"));
    let sse = request
        .headers
        .get("accept")
        .is_some_and(|value| value.split(',').any(|token| token.trim().eq_ignore_ascii_case("text/event-stream")));
    if upgrade || sse {
        return None;
    }
    if policies.timeout_exempt_paths.iter().any(|prefix| request.path.starts_with(prefix.as_str())) {
        return None;
    }
    match policies.timeouts.request_ms {
        0 => None,
        ms => Some(ms),
    }
}

/// Completes the load-shedding permit after the exchange outcome is known.
fn complete_shed_permit(permit: Option<crate::load_shedder::LoadShedPermit>, result: &DispatchResult, started: std::time::Instant) { crate::load_shedder::complete_permit(permit, crate::load_shedder::outcome_status(result), u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)); }

async fn dispatch_isolated(
    targets: ConnectionTargets,
    mut request: HttpRequest,
    peer: SocketAddr,
    request_id: &str,
    subject_slot: Option<Arc<std::sync::Mutex<Option<String>>>>,
    query_credential_slot: Option<Arc<std::sync::atomic::AtomicBool>>,
) -> Result<(u16, Vec<u8>, BTreeMap<String, String>), DomainError> {
    let ConnectionTargets { mux, invoker, factory, admission: _, policies, cancellation, hooks, transport_security: _, peer_credentials } = targets;
    let started = std::time::Instant::now();
    let timeout_ms = transport_request_budget_ms(&policies, &request);
    let mut shed_permit = crate::load_shedder::admit_policies(&policies, crate::access_log::unix_ms_u64(), &request.path, &request.headers, peer)?;
    let hooks_ref = hooks.clone();
    let destroy_emitted = hooks.as_ref().map(|_| Arc::new(std::sync::atomic::AtomicBool::new(false)));
    let tracked_destroy = destroy_emitted.clone();
    if matches!(policies.dispatch_profile, crate::server_config::DispatchProfile::Inline) {
        let dispatch = dispatch_with_hooks_tracked(
            mux.as_ref(), invoker.as_ref(), factory.as_ref(), &mut request, peer, &policies, &cancellation,
            hooks, peer_credentials, tracked_destroy, subject_slot, query_credential_slot, request_id,
        );
        let outcome = match timeout_ms {
            Some(budget_ms) => tokio::time::timeout(Duration::from_millis(budget_ms), dispatch).await,
            None => Ok(dispatch.await),
        };
        let result: DispatchResult = outcome.unwrap_or_else(|_| {
            if policies.red_metrics { crate::access_log::record_http_outcome(504, started); }
            crate::request_hooks::emit_panicked_dispatch_once(hooks_ref.as_ref(), request_id, 504, "HTTP_REQUEST_TIMEOUT", destroy_emitted.as_deref());
            Err(DomainError::new(ErrorKind::Timeout, "HTTP_REQUEST_TIMEOUT", "request timed out"))
        });
        complete_shed_permit(shed_permit.take(), &result, started);
        return result;
    }
    let record_outcome = policies.red_metrics;
    let request_id_owned = request_id.to_owned();
    let joined_fut = tokio::spawn(async move {
        dispatch_with_hooks_tracked(
            mux.as_ref(), invoker.as_ref(), factory.as_ref(), &mut request, peer, &policies,
            &cancellation, hooks, peer_credentials, tracked_destroy, subject_slot, query_credential_slot, &request_id_owned,
        )
        .await
    });
    let abort_handle = joined_fut.abort_handle();
    let joined_outcome = match timeout_ms {
        Some(budget_ms) => tokio::time::timeout(Duration::from_millis(budget_ms), joined_fut).await,
        None => Ok(joined_fut.await),
    };
    match joined_outcome {
        Ok(Ok(output)) => {
            complete_shed_permit(shed_permit.take(), &output, started);
            output
        }
        Ok(Err(join)) if join.is_panic() => {
            if record_outcome { crate::access_log::record_http_outcome(500, started); }
            crate::request_hooks::emit_panicked_dispatch_once(hooks_ref.as_ref(), request_id, 500, "HTTP_SERVER", destroy_emitted.as_deref());
            Err(DomainError::new(ErrorKind::Internal, "HTTP_SERVER", "request handler panicked"))
        }
        Ok(Err(_)) => {
            if record_outcome { crate::access_log::record_http_outcome(503, started); }
            crate::request_hooks::emit_panicked_dispatch_once(hooks_ref.as_ref(), request_id, 503, "HTTP_SERVER", destroy_emitted.as_deref());
            Err(internal("request cancelled"))
        }
        Err(_) => {
            abort_handle.abort();
            if record_outcome { crate::access_log::record_http_outcome(504, started); }
            crate::request_hooks::emit_panicked_dispatch_once(hooks_ref.as_ref(), request_id, 504, "HTTP_REQUEST_TIMEOUT", destroy_emitted.as_deref());
            Err(DomainError::new(ErrorKind::Timeout, "HTTP_REQUEST_TIMEOUT", "request timed out"))
        }
    }
}
#[cfg(test)]
pub(crate) async fn handle_connection<S>(mut stream: S, peer: SocketAddr, targets: ConnectionTargets, version: crate::HttpTransportVersion) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
{
    let started = std::time::Instant::now();
    let conn_guard = match targets.admission.as_ref().map(crate::admission::ConnectionAdmission::accept) {
        Some(Ok(guard)) => Some(guard),
        Some(Err(err)) => {
            drop(crate::http_metrics::ConnectionCountGuard::new());
            crate::access_log::reject_observed_with_security_mode(&mut stream, targets.policies.access_log.as_ref(), None, started, 503, &err, targets.transport_security, crate::http_io::ResponseBodyMode::Normal, crate::http_io::ResponseVersion::Http11).await;
            crate::access_log::graceful_reject_close(&mut stream).await;
            return;
        }
        None => None,
    };
    Box::pin(handle_connection_guarded(stream, peer, targets, version, conn_guard)).await;
}

pub(crate) async fn handle_connection_guarded<S>(
    stream: S,
    peer: SocketAddr,
    targets: ConnectionTargets,
    version: crate::HttpTransportVersion,
    conn_guard: Option<crate::admission::ConnectionGuard>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
{
    // Per-connection pin (not per request): loop future measured 17728 B vs
    // the 16384 B inline threshold after the access-log/head-scratch growth.
    Box::pin(crate::http_conn::handle_connection_loop(stream, peer, targets, version, conn_guard)).await;
}

#[cfg(test)]
pub(crate) async fn dispatch(
    mux: &ProtocolMux,
    invoker: &dyn OperationInvoker,
    factory: &(dyn Fn() -> Pipeline + Send + Sync),
    request: &mut HttpRequest,
    peer: SocketAddr,
    policies: &RoutePolicies,
    cancellation: &CancellationToken,
) -> Result<(u16, Vec<u8>, BTreeMap<String, String>), DomainError> {
    dispatch_with_peer(mux, invoker, factory, request, peer, policies, cancellation, None).await
}
#[expect(clippy::too_many_arguments, reason = "forwards request context and optional UDS peer credentials")]
pub(crate) async fn dispatch_with_peer(
    mux: &ProtocolMux,
    invoker: &dyn OperationInvoker,
    factory: &(dyn Fn() -> Pipeline + Send + Sync),
    request: &mut HttpRequest,
    peer: SocketAddr,
    policies: &RoutePolicies,
    cancellation: &CancellationToken,
    peer_credentials: Option<PeerCredentials>,
) -> Result<(u16, Vec<u8>, BTreeMap<String, String>), DomainError> {
    #[cfg(feature = "rest-formats")]
    let version_headers = match crate::formats::evaluate_version_with_policy(request, &policies.formats_policy) {
        crate::formats::VersionOutcome::Accepted(hdrs) => hdrs,
        _ => BTreeMap::new(),
    };
    let mut reply = dispatch_inner(mux, invoker, factory, request, peer, policies, cancellation, peer_credentials).await?;
    #[cfg(feature = "rest-formats")]
    for (name, value) in version_headers {
        reply.2.entry(name).or_insert(value);
    }
    #[cfg(feature = "rest-formats")]
    if !policies.formats_policy.accepted_media_types().is_empty() {
        crate::formats::append_vary_accept(&mut reply.2);
    }
    Ok(reply)
}

#[expect(clippy::too_many_arguments, reason = "internal dispatch stage takes request, peer and optional credentials")]
async fn dispatch_inner(
    mux: &ProtocolMux,
    invoker: &dyn OperationInvoker,
    factory: &(dyn Fn() -> Pipeline + Send + Sync),
    request: &mut HttpRequest,
    peer: SocketAddr,
    policies: &RoutePolicies,
    cancellation: &CancellationToken,
    peer_credentials: Option<PeerCredentials>,
) -> Result<(u16, Vec<u8>, BTreeMap<String, String>), DomainError> {
    let started = std::time::Instant::now();
    let uds_trusted = peer_credentials.is_some() && policies.proxy_trust.include_unix_socket();
    let trusted_uds = if uds_trusted { TrustedUds::Trusted } else { TrustedUds::Standard };
    inject_server_real_ip(request, peer, policies, trusted_uds);
    promote_forwarded_host(request, if uds_trusted || crate::proxy_trust::peer_is_trusted(peer, policies) { TrustedUds::Trusted } else { TrustedUds::Standard });
    if let Some(rejection) = get_only_rejection(request, policies) {
        return Ok(rejection);
    }
    if let Some(early) = dispatch_early(mux, invoker, request, policies, cancellation, peer, peer_credentials.as_ref()).await {
        let status = match &early {
            Ok((status, _, _)) => *status,
            Err(error) => error.kind().http_status(),
        };
        if policies.red_metrics { crate::access_log::record_http_outcome(status, started); }
        return early;
    }
    let strict_correlation = strict_correlation_id(request, policies.request_id_mode);
    let correlation = if let Some(strict) = strict_correlation {
        strict
    } else if let Some(trace_id) = parse_traceparent(request.headers.get("traceparent").map(String::as_str)) {
        CorrelationId::new(trace_id)
    } else {
        // Hash only when no traceparent supplies the correlation id.
        let digest = fnv_digest(&request.method, &request.path, &request.body);
        let mut id_bytes = [0_u8; 16];
        id_bytes[..8].copy_from_slice(&digest.to_le_bytes());
        CorrelationId::new(Uuid::from_bytes(id_bytes))
    };
    let mut ctx = CallContext::new(TenantScope::Global, correlation, cancellation.child(), ReadConsistency::Primary, ProjectionRole::Public);
    if let Some(creds) = peer_credentials { ctx = ctx.with_peer_credentials(creds); }
    ctx = crate::state::attach_dispatch_extensions(ctx, crate::state::DispatchExtensions { app_state: policies.app_state.clone(), namespaced_state: policies.namespaced_state.clone(), json_codec: policies.json_codec.clone(), max_ranges: policies.max_ranges, default_layout: policies.default_layout.clone() }, policies.timeouts.request_ms);
    let cidrs = trusted_cidrs(policies);
    let call = OperationCall { operation: format!("{} {}", request.method, request.path), payload: std::mem::take(&mut request.body), metadata: crate::extractors::populate_call_metadata(&request.path, &request.headers) };
    let ip = effective_client_ip_trusted(peer, request, &cidrs, crate::proxy_trust::proxy_header_name(policies), trusted_uds);
    let view = pipeline_view(&ctx, call, invoker, request, &ip, policies.app_state.as_ref());
    let mut pipeline = factory();
    let max_resp = pipeline.effective_max_response_bytes();
    let output = pipeline.invoke(view).await?;
    if let Some(cap) = max_resp
        && u64::try_from(output.payload.len()).unwrap_or(u64::MAX) > cap
    {
        return Err(DomainError::new(
            ErrorKind::PayloadTooLarge,
            "RESPONSE_CEILING_EXCEEDED",
            "response exceeded MaxResponseBytes",
        ));
    }
    Ok((output.status, output.payload, output.metadata))
}

#[expect(clippy::too_many_lines, reason = "dispatch early wires many adapter stages in one place")]
async fn dispatch_early(
    mux: &ProtocolMux,
    invoker: &dyn OperationInvoker,
    request: &mut HttpRequest,
    policies: &RoutePolicies,
    cancellation: &CancellationToken, peer: SocketAddr,
    peer_credentials: Option<&PeerCredentials>,
) -> Option<Result<(u16, Vec<u8>, BTreeMap<String, String>), DomainError>> {
    let now_ms = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX));
    #[cfg(feature = "rest")] if !policies.rewrites.is_empty() && let Some(rewritten) = policies.rewrites.resolve(&request.path) { request.path = rewritten; }
    #[cfg(feature = "rest")] if let Some(policy) = &policies.ip_filter && let Err(error) = crate::ip_filter::enforce(policy, &request.path, &request.headers, peer, peer_credentials, policies) { return Some(Err(error)); }
    #[cfg(feature = "wss")]
    if let Some(gateway) = policies.wss.as_deref()
        && let Some(upgrade) = gateway.dispatch_upgrade(request, now_ms)
    {
        return Some(upgrade.map(|up| (up.status, up.body, up.headers)));
    }
    #[cfg(feature = "rest")]
    if let Some(reply) = crate::http_redirect::apply(request, policies) {
        return Some(reply);
    }
    #[cfg(feature = "rest")]
    if let Some(reply) = crate::http_redirect::apply_table(&request.path, &request.method, &policies.redirects) {
        return Some(Ok(reply));
    }
    #[cfg(feature = "rest")]
    if let Some(location) = invoker.trailing_slash_target(&request.method, &request.path) {
        let extra = BTreeMap::from([
            (String::from("Location"), location),
            (String::from("Cache-Control"), String::from("no-store")),
        ]);
        return Some(Ok((307, Vec::new(), extra)));
    }
    if !crate::http_probe::cors_shaped_request(&request.headers)
        && let Some(reply) = crate::http_probe::dispatch_probe_paths(&request.path, policies, cancellation).await {
        return Some(reply);
    }
    if let Some(error) = mux.observe_h2_frame(&request.body, now_ms) {
        return Some(Err(error));
    }
    if sniff_preface(&request.body) == DetectedProtocol::Http2Cleartext
        && request.body.len() >= 9
        && request.body[3] == 0x03
        && let Some(result) = mux.dispatch_stream_h2(&request.body, now_ms, 0)
    {
        return Some(result.map(|_| (200, Vec::new(), BTreeMap::new())));
    }
    if let Some(reply) = mux.dispatch_http_with_headers(
        &request.method,
        &request.body,
        &request.headers,
        if request.is_http2 { crate::HttpTransportVersion::Http2 } else { crate::HttpTransportVersion::Http1 },
    ) {
        return Some(reply.map(|out| (out.status, out.body, out.headers)));
    }
    #[cfg(feature = "rest-formats")]
    #[cfg(feature = "auth")]
    let dispatched = crate::formats::dispatch_formats_with_policy(request, policies.auth.as_deref(), &policies.formats_policy);
    #[cfg(all(feature = "rest-formats", not(feature = "auth")))]
    let dispatched = crate::formats::dispatch_formats_with_policy(request, &policies.formats_policy);
    #[cfg(feature = "rest-formats")]
    if let Some(response) = dispatched {
        return Some(response.map(|out| (out.status, out.body, out.headers)));
    }
    #[cfg(feature = "rest")]
    match crate::http_adapters::method_aware_dispatch(mux, request, invoker) {
        Ok(Some(reply)) => {
            #[cfg(feature = "rest")]
            if reply.0 == 405
                && let Some(slot) = &policies.method_not_allowed_handler
            {
                let allow = reply.2.iter().find(|(k, _)| k.eq_ignore_ascii_case("allow")).map(|(_, v)| v.clone()).or_else(|| mux_method_not_allowed(mux, &request.method, &request.path));
                if let Some(allow) = allow {
                    let (status, body, mut headers) = (slot.0)(request, &allow);
                    if !headers.keys().any(|name| name.eq_ignore_ascii_case("allow")) {
                        headers.insert(String::from("allow"), allow);
                    }
                    return Some(Ok((status, body, headers)));
                }
            }
            return Some(Ok(reply));
        }
        Ok(None) => {}
        Err(error) => return Some(Err(error)),
    }
    match mux.dispatch_http_with(&request.method, &request.path, &request.body, &request.headers, invoker) {
        Some(Ok(out)) => {
            #[cfg(feature = "rest")]
            if out.status == 405
                && let Some(slot) = &policies.method_not_allowed_handler
            {
                let allow = out.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("allow")).map(|(_, v)| v.clone()).or_else(|| mux_method_not_allowed(mux, &request.method, &request.path));
                if let Some(allow) = allow {
                    let (status, body, mut headers) = (slot.0)(request, &allow);
                    if !headers.keys().any(|name| name.eq_ignore_ascii_case("allow")) {
                        headers.insert(String::from("allow"), allow);
                    }
                    return Some(Ok((status, body, headers)));
                }
            }
            return Some(Ok((out.status, out.body, out.headers)));
        }
        Some(Err(error)) => return Some(Err(error)),
        None => {}
    }
    #[cfg(feature = "rest")]
    if !mux.routes_metadata().is_empty() {
        if let Some(slot) = &policies.method_not_allowed_handler
            && let Some(allow) = mux_method_not_allowed(mux, &request.method, &request.path)
        {
            let (status, body, mut headers) = (slot.0)(request, &allow);
            if !headers.keys().any(|name| name.eq_ignore_ascii_case("allow")) {
                headers.insert(String::from("allow"), allow);
            }
            return Some(Ok((status, body, headers)));
        }
        if let Some(slot) = &policies.not_found_handler {
            let (status, body, headers) = (slot.0)(request);
            return Some(Ok((status, body, headers)));
        }
    }
    None
}
/// Sorted `Allow` value when `path` matches a mux route under another method, else `None`.
#[cfg(feature = "rest")]
fn mux_method_not_allowed(mux: &ProtocolMux, method: &str, path: &str) -> Option<String> {
    let wanted = if method.eq_ignore_ascii_case("HEAD") { "GET" } else { method };
    let mut allow: Vec<String> = Vec::new();
    let mut path_matched = false;
    for (route_method, pattern) in mux.routes_metadata() {
        if facade_pattern_matches(pattern, path) {
            path_matched = true;
            if route_method.eq_ignore_ascii_case(wanted) { return None; }
            let upper = route_method.to_ascii_uppercase();
            if !allow.contains(&upper) { allow.push(upper); }
        }
    }
    if path_matched {
        if allow.iter().any(|m| m == "GET") && !allow.iter().any(|m| m == "HEAD") { allow.push(String::from("HEAD")); }
        allow.sort();
        Some(allow.join(", "))
    } else { None }
}

/// Decides whether a facade mux pattern accepts a concrete path (`{param}`/`:param`/`*rest`).
#[cfg(feature = "rest")]
fn facade_pattern_matches(pattern: &str, path: &str) -> bool {
    let bare = path.split('?').next().unwrap_or(path);
    let mut pattern_segments = pattern.split('/');
    let mut path_segments = bare.split('/');
    loop {
        match (pattern_segments.next(), path_segments.next()) {
            (None, None) => return true,
            (Some(segment), _) if segment.starts_with('*') => return true,
            (Some(segment), Some(value)) => {
                let placeholder = (segment.starts_with('{') && segment.ends_with('}')) || segment.starts_with(':');
                if !placeholder && segment != value { return false; }
            }
            _ => return false,
        }
    }
}

fn pipeline_view<'a>(ctx: &'a CallContext, call: OperationCall, invoker: &'a dyn OperationInvoker, request: &'a HttpRequest, ip: &'a str, app_state: Option<&Arc<crate::state::AppState>>) -> PipelineRequest<'a> {
    let host = request.headers.get("host").map(String::as_str);
    let view = PipelineRequest::new_owned(ctx, call, invoker, &request.headers, &request.method, &request.path)
        .with_query(request.path.split_once('?').map_or("", |(_, q)| q))
        .with_client_ip(ip);
    let view = match app_state { Some(state) => view.with_app_state(Arc::clone(state)), None => view };
    match host {
        Some(host) => view.with_host(host),
        None => view,
    }
}

pub(crate) type DispatchResult = Result<(u16, Vec<u8>, BTreeMap<String, String>), DomainError>;
#[path = "http_dispatch_errors.rs"]
mod errors_impl;
pub(crate) use errors_impl::{
    TrustedUds, auth_challenge_headers, correlation_headers, effective_client_ip_trusted, error_body,
    error_body_correlated, error_finish_headers, get_only_rejection, inject_server_real_ip,
    internal, join_list_header, mark_cache_control_private, promote_forwarded_host, response_time_header, strict_correlation_id, take_early_hints,
};

#[cfg(test)] #[path = "http_dispatch_tests.rs"] mod tests;
