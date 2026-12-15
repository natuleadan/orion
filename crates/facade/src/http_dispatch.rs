//! Connection dispatch: trust resolution, sanitization and pipeline fan-out.
//!
//! Owns everything between the accept loop and the operation pipeline:
//! proxy trust, client-IP resolution, `traceparent` parsing, inbound
//! sanitization, isolated dispatch and response error bodies.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use orion_contracts::{
    CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind, OperationCall,
    OperationInvoker, PeerCredentials, ProjectionRole, ReadConsistency, TenantScope, Uuid,
};
use orion_security::{HeaderSanitize, ProxyTrust, TrustedCidrs};
use tokio::io::AsyncWriteExt;

use crate::access_log::{capture_log_fields, elapsed_ms};
use crate::server_span::ServerSpanCapture;
use crate::header_sanitize::sanitize_inbound_headers;
use crate::http_server::HttpRequest;
use crate::http_targets::ConnectionTargets;
use crate::http_util::fnv_digest;
use crate::mux::{DetectedProtocol, ProtocolMux, sniff_preface};
use crate::pipeline::{Pipeline, PipelineRequest};
use crate::request_hooks::dispatch_with_hooks_tracked;
use crate::route_policies::RoutePolicies;

/// Returns `true` when `peer` falls inside the configured trusted proxy CIDRs.
pub(crate) fn is_trusted_proxy(peer: std::net::IpAddr, proxies: &[String]) -> bool {
    if proxies.is_empty() { return false; }
    let refs: Vec<&str> = proxies.iter().map(String::as_str).collect();
    TrustedCidrs::try_from(refs.as_slice()).is_ok_and(|cidrs| cidrs.allows(peer))
}

/// Resolves the client IP right-to-left, skipping only trusted proxies.
pub(crate) fn effective_client_ip(
    peer: SocketAddr,
    request: &HttpRequest,
    proxies: &[String],
) -> String {
    if !is_trusted_proxy(peer.ip(), proxies) { return peer.ip().to_string(); }
    if let Some(forwarded) = request.headers.get("x-forwarded-for") {
        for hop in forwarded.rsplit(',').map(str::trim).filter(|h| !h.is_empty()) {
            let Ok(ip) = hop.parse::<IpAddr>() else { return peer.ip().to_string(); };
            if !is_trusted_proxy(ip, proxies) { return ip.to_string(); }
        }
    }
    peer.ip().to_string()
}

/// Parses a W3C `traceparent` header into a trace ID, if valid.
///
/// Delegates to the contracts-owned parser so the header has a single owner;
/// the span half is ignored on this path today.
pub(crate) fn parse_traceparent(header: Option<&str>) -> Option<Uuid> {
    Some(Uuid::from_bytes(orion_contracts::TraceContext::parse_traceparent(header?)?.trace_id))
}

fn effective_proxies(policies: &RoutePolicies) -> Vec<String> {
    if let Some(live) = &policies.live_trusted_proxies
        && let Ok(guard) = live.read()
    {
        return guard.clone();
    }
    policies.trusted_proxies.clone()
}

/// Strips spoofable identity/proxy headers for untrusted peers. Trusted
/// proxies keep their headers so `X-Forwarded-For` survives for client-IP
/// resolution downstream.
pub(crate) fn sanitize_inbound(request: &mut HttpRequest, peer: SocketAddr, policies: &RoutePolicies) -> Result<(), DomainError> {
    let proxies = effective_proxies(policies);
    let trust = if is_trusted_proxy(peer.ip(), &proxies) { ProxyTrust::Trusted } else { ProxyTrust::Untrusted };
    let mut raw: Vec<(String, String)> = std::mem::take(&mut request.headers).into_iter().collect();
    sanitize_inbound_headers(&mut raw, trust)?;
    request.headers = raw.into_iter().collect();
    Ok(())
}

/// Dispatches one request on an isolated task: a panicking hook or handler
/// resolves to `500` on this socket instead of tearing down the listener.
async fn dispatch_isolated(
    targets: ConnectionTargets,
    request: HttpRequest,
    peer: SocketAddr,
    request_id: &str,
    subject_slot: Option<Arc<std::sync::Mutex<Option<String>>>>,
) -> Result<(u16, Vec<u8>, BTreeMap<String, String>), DomainError> {
    let ConnectionTargets { mux, invoker, factory, admission: _, policies, cancellation, hooks, transport_security: _, peer_credentials } = targets;
    let started = std::time::Instant::now();
    let timeout_ms = policies.timeouts.request_ms.max(1);
    let mut shed_permit = crate::load_shedder::admit_policies(&policies, crate::access_log::unix_ms_u64(), &request.path)?;
    let hooks_ref = hooks.clone();
    let destroy_emitted = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let tracked_destroy = Arc::clone(&destroy_emitted);
    let joined_fut = tokio::spawn(async move {
        dispatch_with_hooks_tracked(
            mux.as_ref(),
            invoker.as_ref(),
            factory.as_ref(),
            &request,
            peer,
            &policies,
            &cancellation,
            hooks,
            peer_credentials,
            tracked_destroy,
            subject_slot,
        )
        .await
    });
    let abort_handle = joined_fut.abort_handle();
    match tokio::time::timeout(std::time::Duration::from_millis(timeout_ms), joined_fut).await {
        Ok(Ok(output)) => {
            crate::load_shedder::complete_permit(shed_permit.take(), crate::load_shedder::outcome_status(&output), u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX));
            output
        }
        Ok(Err(join)) if join.is_panic() => {
            crate::access_log::record_http_outcome(500, started);
            crate::request_hooks::emit_panicked_dispatch_once(hooks_ref.as_ref(), request_id, 500, "HTTP_SERVER", &destroy_emitted);
            Err(DomainError::new(
                ErrorKind::Internal,
                "HTTP_SERVER",
                "request handler panicked",
            ))
        }
        Ok(Err(_)) => {
            crate::access_log::record_http_outcome(503, started);
            crate::request_hooks::emit_panicked_dispatch_once(hooks_ref.as_ref(), request_id, 503, "HTTP_SERVER", &destroy_emitted);
            Err(internal("request cancelled"))
        }
        Err(_) => {
            abort_handle.abort();
            crate::access_log::record_http_outcome(504, started);
            crate::request_hooks::emit_panicked_dispatch_once(hooks_ref.as_ref(), request_id, 504, "HTTP_REQUEST_TIMEOUT", &destroy_emitted);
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
            crate::access_log::reject_observed_with_security(&mut stream, targets.policies.access_log.as_ref(), None, started, 503, &err, targets.transport_security).await;
            return;
        }
        None => None,
    };
    handle_connection_guarded(stream, peer, targets, version, conn_guard).await;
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
    crate::http_conn::handle_connection_loop(stream, peer, targets, version, conn_guard).await;
}

pub(crate) async fn finish_connection<S>(
    stream: &mut S,
    targets: ConnectionTargets,
    request: HttpRequest,
    peer: SocketAddr,
    requested: crate::http_io::ConnectionDisposition,
) -> crate::http_io::ConnectionDisposition where
    S: tokio::io::AsyncWrite + Unpin,
{
    let transport_security = targets.transport_security;
    let timeouts = targets.policies.timeouts;
    let request_id = crate::request_hooks::request_id_from(&request);
    let ts_ms = crate::access_log::unix_ms_u64();
    let started = std::time::Instant::now();
    let _in_flight = crate::http_metrics::InFlightGuard::new();
    let access_log = targets.policies.access_log.clone();
    let mut log_capture = access_log.as_ref().map(|_| capture_log_fields(&request));
    let span_capture = targets.policies.span_exporter.as_ref().map(|runtime| ServerSpanCapture::capture(&request, &targets.mux, runtime.clone()));
    if let (Some(captured), Some(span)) = (&mut log_capture, &span_capture) {
        captured.span_id = crate::access_log::hex_bytes(&span.context().span_id);
        if captured.trace_id.is_empty() { captured.trace_id = crate::access_log::hex_bytes(&span.context().trace_id); }
    }
    let record_status = targets.policies.route_status_metrics; let record_duration = targets.policies.route_duration_metrics; let route_template = if record_status || record_duration { crate::server_span::route_template(&targets.mux, &request.method, &request.path) } else { None }; let compression_policies = targets.policies.response_compression.then(|| targets.policies.clone()); let accept_encoding = request.headers.get("accept-encoding").cloned();
    let path_has_template = route_template.is_some() || targets.mux.has_route_template(&request.method, &request.path); let request_method = crate::server_span::static_method(&request.method);
    let subject_slot = access_log.as_ref().is_some_and(crate::access_log::AccessLogRuntime::includes_subject).then(|| Arc::new(std::sync::Mutex::new(None)));
    let response = dispatch_isolated(targets, request, peer, &request_id, subject_slot.clone()).await;
    if let (Some(captured), Some(slot)) = (&mut log_capture, &subject_slot) && let Ok(mut guard) = slot.lock() {
        captured.subject = guard.take();
    }
    let status = match &response {
        Ok((status, _, _)) => *status,
        Err(error) => error.kind().http_status(),
    };
    let mut actual = requested;
    let outcome_response_bytes: u64; let mut outcome_error_code: Option<String> = None;
    match response {
        Ok((status, body, mut extra)) => {
            if extra.contains_key("upgrade") && body.starts_with(b"HTTP/1.1 ") {
                let _ = stream.write_all(&body).await;
                if let Some(runtime) = &access_log {
                    runtime.emit_captured(log_capture.as_ref(), status, elapsed_ms(started), u64::try_from(body.len()).unwrap_or(u64::MAX), None);
                }
                if let Some(capture) = &span_capture {
                    capture.finish(status);
                }
                if let Some(template) = route_template {
                    if record_status { crate::http_metrics::record_route_status(template, request_method, status); }
                    if record_duration { crate::http_metrics::record_route_duration(template, request_method, elapsed_ms(started)); }
                } else if status == 404 && !path_has_template {
                    orion_contracts::record_unmatched();
                }
                return crate::http_io::ConnectionDisposition::Close;
            }
            if extra.iter().any(|(k, v)| {
                k.eq_ignore_ascii_case("connection")
                    && v.split(',').any(|t| t.trim().eq_ignore_ascii_case("close"))
            }) {
                actual = crate::http_io::ConnectionDisposition::Close;
            }
            for (name, value) in correlation_headers(&request_id, ts_ms) {
                extra.entry(name).or_insert(value);
            }
            let body = crate::http_server::maybe_compress_response(compression_policies.as_ref(), status, accept_encoding.as_deref(), &mut extra, body);
            outcome_response_bytes = u64::try_from(body.len()).unwrap_or(u64::MAX);
            if crate::http_io::write_response_with_disposition(stream, status, &body, &extra, transport_security, timeouts, actual).await.is_err() {
                actual = crate::http_io::ConnectionDisposition::Close;
            }
        }
        Err(err) => {
            outcome_error_code = Some(err.code().to_owned());
            let body = error_body_correlated(&err, &request_id, ts_ms); outcome_response_bytes = u64::try_from(body.len()).unwrap_or(u64::MAX);
            let mut headers = correlation_headers(&request_id, ts_ms);
            headers.insert(String::from("content-type"), String::from("application/problem+json"));
            if err.kind().http_status() >= 500 {
                actual = crate::http_io::ConnectionDisposition::Close;
            }
            if crate::http_io::write_response_with_disposition(stream, err.kind().http_status(), &body, &headers, transport_security, timeouts, actual).await.is_err() {
                actual = crate::http_io::ConnectionDisposition::Close;
            }
        }
    }
    if let Some(runtime) = &access_log {
        runtime.emit_captured(log_capture.as_ref(), status, elapsed_ms(started), outcome_response_bytes, outcome_error_code.as_deref());
    }
    if let Some(capture) = &span_capture {
        capture.finish(status);
    }
    if let Some(template) = route_template {
        if record_status { crate::http_metrics::record_route_status(template, request_method, status); }
        if record_duration { crate::http_metrics::record_route_duration(template, request_method, elapsed_ms(started)); }
    } else if status == 404 && !path_has_template {
        orion_contracts::record_unmatched();
    }
    actual
}


#[cfg(test)]
pub(crate) async fn dispatch(
    mux: &ProtocolMux,
    invoker: &dyn OperationInvoker,
    factory: &(dyn Fn() -> Pipeline + Send + Sync),
    request: &HttpRequest,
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
    request: &HttpRequest,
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
    Ok(reply)
}

#[expect(clippy::too_many_arguments, reason = "internal dispatch stage takes request, peer and optional credentials")]
async fn dispatch_inner(
    mux: &ProtocolMux,
    invoker: &dyn OperationInvoker,
    factory: &(dyn Fn() -> Pipeline + Send + Sync),
    request: &HttpRequest,
    peer: SocketAddr,
    policies: &RoutePolicies,
    cancellation: &CancellationToken,
    peer_credentials: Option<PeerCredentials>,
) -> Result<(u16, Vec<u8>, BTreeMap<String, String>), DomainError> {
    let started = std::time::Instant::now();
    if let Some(early) = dispatch_early(mux, invoker, request, policies, cancellation).await {
        let status = match &early {
            Ok((status, _, _)) => *status,
            Err(error) => error.kind().http_status(),
        };
        crate::access_log::record_http_outcome(status, started);
        return early;
    }
    let digest = fnv_digest(&request.method, &request.path, &request.body);
    let mut id_bytes = [0_u8; 16];
    id_bytes[..8].copy_from_slice(&digest.to_le_bytes());
    let correlation = parse_traceparent(request.headers.get("traceparent").map(String::as_str))
        .map_or_else(
            || CorrelationId::new(Uuid::from_bytes(id_bytes)),
            CorrelationId::new,
        );
    let mut ctx = CallContext::new(
        TenantScope::Global,
        correlation,
        cancellation.child(),
        ReadConsistency::Primary,
        ProjectionRole::Public,
    );
    if let Some(creds) = peer_credentials {
        ctx = ctx.with_peer_credentials(creds);
    }
    let call = OperationCall {
        operation: format!("{} {}", request.method, request.path),
        payload: request.body.clone(),
        metadata: crate::extractors::populate_call_metadata(&request.path, &request.headers),
    };
    let proxies = effective_proxies(policies);
    let ip = effective_client_ip(peer, request, &proxies);
    let view = pipeline_view(&ctx, &call, invoker, request, &ip);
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

async fn dispatch_early(
    mux: &ProtocolMux,
    invoker: &dyn OperationInvoker,
    request: &HttpRequest,
    policies: &RoutePolicies,
    cancellation: &CancellationToken,
) -> Option<Result<(u16, Vec<u8>, BTreeMap<String, String>), DomainError>> {
    let now_ms = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX));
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
    if let Some(reply) = crate::http_redirect::apply_table(&request.path, &policies.redirects) {
        return Some(Ok(reply));
    }
    if let Some(reply) = crate::http_probe::dispatch_probe_paths(&request.path, policies, cancellation).await {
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
        Ok(Some(reply)) => return Some(Ok(reply)),
        Ok(None) => {}
        Err(error) => return Some(Err(error)),
    }
    if let Some(response) = mux.dispatch_http_with(
        &request.method,
        &request.path,
        &request.body,
        &request.headers,
        invoker,
    ) {
        return Some(response.map(|out| (out.status, out.body, out.headers)));
    }
    None
}
fn pipeline_view<'a>(
    ctx: &'a CallContext,
    call: &'a OperationCall,
    invoker: &'a dyn OperationInvoker,
    request: &'a HttpRequest,
    ip: &'a str,
) -> PipelineRequest<'a> {
    let host = request.headers.get("host").map(String::as_str);
    let view = PipelineRequest::new(ctx, call, invoker, &request.headers, &request.method, &request.path)
        .with_query(request.path.split_once('?').map_or("", |(_, q)| q))
        .with_client_ip(ip);
    match host {
        Some(host) => view.with_host(host),
        None => view,
    }
}

pub(crate) type DispatchResult = Result<(u16, Vec<u8>, BTreeMap<String, String>), DomainError>;

pub(crate) fn correlation_headers(request_id: &str, timestamp_ms: u64) -> BTreeMap<String, String> {
    let mut headers = BTreeMap::new();
    headers.insert(String::from("x-request-id"), HeaderSanitize::sanitize_component(request_id));
    headers.insert(String::from("x-request-timestamp"), timestamp_ms.to_string());
    headers
}

fn format_error_json(err: &DomainError, correlation: Option<(&str, u64)>) -> Vec<u8> {
    let status = err.kind().http_status();
    let (title, detail, code) = if status >= 500 {
        ("Internal Server Error", "internal server error", "internal_error")
    } else {
        ("Domain Error", err.message(), err.code())
    };
    let title = orion_security::escape_json_string(title);
    let detail = orion_security::escape_json_string(&HeaderSanitize::sanitize_component(detail));
    let code = orion_security::escape_json_string(&HeaderSanitize::sanitize_component(code));
    let corr_part = match correlation {
        Some((request_id, ts_ms)) => {
            let req_id = orion_security::escape_json_string(&HeaderSanitize::sanitize_component(request_id));
            format!(",\"request_id\":\"{req_id}\",\"timestamp_ms\":{ts_ms}")
        }
        None => String::new(),
    };
    let backtrace_part = if cfg!(debug_assertions) {
        err.backtrace().map_or_else(String::new, |trace| {
            format!(",\"backtrace\":\"{}\"", orion_security::escape_json_string(trace))
        })
    } else {
        String::new()
    };
    format!(
        "{{\"type\":\"about:blank\",\"title\":\"{title}\",\"status\":{status},\"detail\":\"{detail}\",\"code\":\"{code}\"{corr_part}{backtrace_part}}}"
    )
    .into_bytes()
}

pub(crate) fn error_body_correlated(err: &DomainError, request_id: &str, timestamp_ms: u64) -> Vec<u8> {
    format_error_json(err, Some((request_id, timestamp_ms)))
}

pub(crate) fn error_body(err: &DomainError) -> Vec<u8> {
    format_error_json(err, None)
}
pub(crate) fn internal(message: &'static str) -> DomainError { DomainError::new(ErrorKind::Unavailable, "HTTP_SERVER", message) }
#[cfg(test)] #[path = "http_dispatch_tests.rs"] mod tests;
