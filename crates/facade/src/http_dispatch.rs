//! Connection dispatch: trust resolution, sanitization and pipeline fan-out.
//!
//! Owns everything between the accept loop and the operation pipeline:
//! proxy trust, client-IP resolution, `traceparent` parsing, inbound
//! sanitization, isolated dispatch and response error bodies.

use std::collections::BTreeMap;
#[cfg(feature = "rest")]
use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use orion_contracts::{
    CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind, OperationCall,
    OperationInvoker, ProjectionRole, ReadConsistency, TenantScope, Uuid,
};
use orion_security::{HeaderSanitize, ProxyTrust, TrustedCidrs};
#[cfg(feature = "rest")]
use orion_transport_rest::redirect::MethodAwarePipeline;
#[cfg(feature = "rest")]
use orion_transport_rest::router::RouteResolution;
#[cfg(feature = "rest")]
use orion_transport_rest::{
    CachePolicy, HttpMethod as RestHttpMethod, HttpRequest as RestHttpRequest, PipelinePolicy,
    RedirectPolicy, Router,
};
use tokio::io::AsyncWriteExt;

use crate::access_log::{LogCapture, capture_log_fields, elapsed_ms, reject_observed_with_security};
use crate::server_span::ServerSpanCapture;
use crate::header_sanitize::sanitize_inbound_headers;
use crate::http_probe::probe_state;
use crate::http_server::{HttpRequest, read_request_with_cap, write_response_with_security};
use crate::http_targets::ConnectionTargets;
use crate::http_util::fnv_digest;
use crate::mux::{DetectedProtocol, ProtocolMux, sniff_preface};
use crate::pipeline::{Pipeline, PipelineRequest};
use crate::request_hooks::dispatch_with_hooks;
use crate::route_policies::RoutePolicies;

/// Returns `true` when `peer` falls inside the configured trusted proxy CIDRs.
pub(crate) fn is_trusted_proxy(peer: std::net::IpAddr, proxies: &[String]) -> bool {
    if proxies.is_empty() { return false; }
    let refs: Vec<&str> = proxies.iter().map(String::as_str).collect();
    TrustedCidrs::try_from(refs.as_slice()).is_ok_and(|cidrs| cidrs.allows(peer))
}

/// Resolves the client IP, trusting `X-Forwarded-For` only from trusted proxies.
pub(crate) fn effective_client_ip(
    peer: SocketAddr,
    request: &HttpRequest,
    proxies: &[String],
) -> String {
    if !is_trusted_proxy(peer.ip(), proxies) { return peer.ip().to_string(); }
    if let Some(forwarded) = request.headers.get("x-forwarded-for") {
        if let Some(first) = forwarded.split(',').next().map(str::trim).filter(|hop| !hop.is_empty()) {
            return String::from(first);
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

/// Strips spoofable identity/proxy headers for untrusted peers. Trusted
/// proxies keep their headers so `X-Forwarded-For` survives for client-IP
/// resolution downstream.
pub(crate) fn sanitize_inbound(request: &mut HttpRequest, peer: SocketAddr, policies: &RoutePolicies) -> Result<(), DomainError> {
    let trust = if is_trusted_proxy(peer.ip(), &policies.trusted_proxies) { ProxyTrust::Trusted } else { ProxyTrust::Untrusted };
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
) -> Result<(u16, Vec<u8>, BTreeMap<String, String>), DomainError> {
    let ConnectionTargets { mux, invoker, factory, admission: _, policies, cancellation, hooks, transport_security: _ } = targets;
    let joined = tokio::spawn(async move {
        dispatch_with_hooks(
            mux.as_ref(),
            invoker.as_ref(),
            factory.as_ref(),
            &request,
            peer,
            &policies,
            &cancellation,
            hooks.clone(),
        )
        .await
    })
    .await;
    match joined {
        Ok(output) => output,
        Err(join) if join.is_panic() => Err(DomainError::new(
            ErrorKind::Internal,
            "HTTP_SERVER",
            "request handler panicked",
        )),
        Err(_) => Err(internal("request cancelled")),
    }
}
#[cfg(test)]
pub(crate) async fn handle_connection<S>(mut stream: S, peer: SocketAddr, targets: ConnectionTargets, version: crate::HttpTransportVersion) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let started = std::time::Instant::now();
    let conn_guard = match targets.admission.as_ref().map(crate::admission::ConnectionAdmission::accept) {
        Some(Ok(guard)) => Some(guard),
        Some(Err(err)) => {
            reject_observed_with_security(&mut stream, targets.policies.access_log.as_ref(), None, started, 503, &err, targets.transport_security).await;
            return;
        }
        None => None,
    };
    handle_connection_guarded(stream, peer, targets, version, conn_guard).await;
}

pub(crate) async fn handle_connection_guarded<S>(
    mut stream: S,
    peer: SocketAddr,
    targets: ConnectionTargets,
    version: crate::HttpTransportVersion,
    conn_guard: Option<crate::admission::ConnectionGuard>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let ConnectionTargets { mux, invoker, factory, admission, policies, cancellation, hooks, transport_security } = targets;
    let started = std::time::Instant::now();
    let mut log_capture: Option<LogCapture> = None;
    let socket_guard = conn_guard;
    let mut request = match tokio::time::timeout(
        std::time::Duration::from_secs(5),
        read_request_with_cap(&mut stream, |path| factory().effective_max_body_bytes(path)),
    )
    .await
    {
        Ok(Ok(request)) => request,
        Ok(Err(err)) => {
            let status = err.kind().http_status();
            reject_observed_with_security(&mut stream, policies.access_log.as_ref(), log_capture.as_ref(), started, status, &err, transport_security).await;
            return;
        }
        Err(_) => {
            let err = internal("request timeout");
            reject_observed_with_security(&mut stream, policies.access_log.as_ref(), log_capture.as_ref(), started, 504, &err, transport_security).await;
            return;
        }
    };
    request.is_http2 = version == crate::HttpTransportVersion::Http2;
    if policies.access_log.is_some() {
        log_capture = Some(capture_log_fields(&request));
    }
    let request_guard = match admission.as_ref().map(crate::admission::ConnectionAdmission::start_request) {
        Some(Ok(guard)) => Some(guard),
        Some(Err(err)) => {
            let status = err.kind().http_status();
            reject_observed_with_security(&mut stream, policies.access_log.as_ref(), log_capture.as_ref(), started, status, &err, transport_security).await;
            return;
        }
        None => None,
    };
    if let Err(error) = sanitize_inbound(&mut request, peer, &policies) {
        let status = error.kind().http_status();
        reject_observed_with_security(&mut stream, policies.access_log.as_ref(), log_capture.as_ref(), started, status, &error, transport_security).await;
        return;
    }
    finish_connection(
        &mut stream,
        ConnectionTargets { mux, invoker, factory, admission, policies, cancellation, hooks, transport_security },
        request,
        peer,
    )
    .await;
    drop(request_guard);
    drop(socket_guard);
}

async fn finish_connection<S>(
    stream: &mut S,
    targets: ConnectionTargets,
    request: HttpRequest,
    peer: SocketAddr,
) where
    S: tokio::io::AsyncWrite + Unpin,
{
    let transport_security = targets.transport_security;
    let started = std::time::Instant::now();
    let _in_flight = crate::http_metrics::InFlightGuard::new();
    let access_log = targets.policies.access_log.clone();
    let mut log_capture = access_log.as_ref().map(|_| capture_log_fields(&request));
    let span_capture = targets.policies.span_exporter.as_ref().map(|runtime| ServerSpanCapture::capture(&request, &targets.mux, runtime.clone()));
    if let (Some(captured), Some(span)) = (&mut log_capture, &span_capture) {
        captured.span_id = crate::access_log::hex_bytes(&span.context().span_id);
        if captured.trace_id.is_empty() { captured.trace_id = crate::access_log::hex_bytes(&span.context().trace_id); }
    }
    let route_template = if targets.policies.route_status_metrics { crate::server_span::route_template(&targets.mux, &request.method, &request.path) } else { None }; let compression_policies = targets.policies.response_compression.then(|| targets.policies.clone()); let accept_encoding = request.headers.get("accept-encoding").cloned();
    let path_has_template = route_template.is_some() || targets.mux.has_route_template(&request.method, &request.path); let request_method = crate::server_span::static_method(&request.method);
    let response = dispatch_isolated(targets, request, peer).await;
    let status = match &response {
        Ok((status, _, _)) => *status,
        Err(error) => error.kind().http_status(),
    };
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
                    crate::http_metrics::record_route_status(template, request_method, status);
                } else if status == 404 && !path_has_template {
                    orion_contracts::record_unmatched();
                }
                return;
            }
            let body = crate::http_server::maybe_compress_response(compression_policies.as_ref(), status, accept_encoding.as_deref(), &mut extra, body);
            outcome_response_bytes = u64::try_from(body.len()).unwrap_or(u64::MAX);
            let _ = write_response_with_security(stream, status, &body, &extra, transport_security).await;
        }
        Err(err) => {
            outcome_error_code = Some(err.code().to_owned());
            let body = error_body(&err); outcome_response_bytes = u64::try_from(body.len()).unwrap_or(u64::MAX);
            let _ = write_response_with_security(stream, err.kind().http_status(), &body, &BTreeMap::from([(String::from("content-type"), String::from("application/problem+json"))]), transport_security).await;
        }
    }
    if let Some(runtime) = &access_log {
        runtime.emit_captured(log_capture.as_ref(), status, elapsed_ms(started), outcome_response_bytes, outcome_error_code.as_deref());
    }
    if let Some(capture) = &span_capture {
        capture.finish(status);
    }
    if let Some(template) = route_template {
        crate::http_metrics::record_route_status(template, request_method, status);
    } else if status == 404 && !path_has_template {
        orion_contracts::record_unmatched();
    }
}


#[cfg(feature = "rest")]
type HttpReply = (u16, Vec<u8>, BTreeMap<String, String>);

/// Maps a wire method token onto the closed REST pipeline method set.
#[cfg(feature = "rest")]
fn rest_method(method: &str) -> Option<RestHttpMethod> {
    match method {
        "GET" => Some(RestHttpMethod::Get),
        "HEAD" => Some(RestHttpMethod::Head),
        "POST" => Some(RestHttpMethod::Post),
        "PUT" => Some(RestHttpMethod::Put),
        "PATCH" => Some(RestHttpMethod::Patch),
        "DELETE" => Some(RestHttpMethod::Delete),
        _ => None,
    }
}

/// Resolves method-awareness for adapter-declared routes before fallback dispatch.
///
/// `HEAD` falls back to the registered `GET` route with an empty body; a path
/// served only by other methods yields `405` with the canonical `Allow` value.
#[cfg(feature = "rest")]
fn method_aware_dispatch(
    mux: &ProtocolMux,
    request: &crate::http_server::HttpRequest,
    invoker: &dyn OperationInvoker,
) -> Result<Option<HttpReply>, DomainError> {
    if mux.route_http(&request.method, &request.path, None).is_some() {
        return Ok(None);
    }
    let Some(rest_method) = rest_method(&request.method) else {
        return Ok(None);
    };
    let mut app = MethodAwarePipeline::new(
        PipelinePolicy::new().with_posture(RedirectPolicy::None, CachePolicy::Public),
    );
    let mut router = Router::<Vec<u8>>::new();
    let mut seen = BTreeSet::new();
    for (method, pattern) in mux.routes_metadata() {
        if !seen.insert((method, pattern)) {
            continue;
        }
        app.add_route(method, pattern, Vec::new());
        router.add_route(method, pattern, Vec::new());
    }
    match router.resolve(&request.method, &request.path) {
        RouteResolution::HeadFallback => {
            if let Some(reply) = mux.dispatch_http_with(
                "GET",
                &request.path,
                &request.body,
                &request.headers,
                invoker,
            ) {
                let reply = reply?;
                return Ok(Some((reply.status, Vec::new(), reply.headers)));
            }
        }
        RouteResolution::MethodNotAllowed { .. } => {
            let query = request.path.split_once('?').map_or("", |(_, query)| query);
    let headers: Vec<(String, String)> = request.headers.iter().map(|(n, v)| (n.clone(), v.clone())).collect();
    let rest = RestHttpRequest::new(rest_method, &request.path, query, &headers, &request.body, 0);
            let response = app.handle(&rest);
            let mut extra = BTreeMap::new();
            for name in ["Allow", "Content-Type", "Cache-Control"] {
                if let Some(value) = response.header(name) {
                    extra.insert(String::from(name), String::from(value));
                }
            }
            return Ok(Some((response.status(), response.body().to_vec(), extra)));
        }
        _ => {}
    }
    Ok(None)
}

pub(crate) async fn dispatch(
    mux: &ProtocolMux,
    invoker: &dyn OperationInvoker,
    factory: &(dyn Fn() -> Pipeline + Send + Sync),
    request: &HttpRequest,
    peer: SocketAddr,
    policies: &RoutePolicies,
    cancellation: &CancellationToken,
) -> Result<(u16, Vec<u8>, BTreeMap<String, String>), DomainError> {
    #[cfg(feature = "rest-formats")]
    let version_headers = match crate::formats::evaluate_version(request) {
        crate::formats::VersionOutcome::Accepted(hdrs) => hdrs,
        _ => BTreeMap::new(),
    };
    let mut reply = dispatch_inner(mux, invoker, factory, request, peer, policies, cancellation).await?;
    #[cfg(feature = "rest-formats")]
    for (name, value) in version_headers {
        reply.2.entry(name).or_insert(value);
    }
    Ok(reply)
}

async fn dispatch_inner(
    mux: &ProtocolMux,
    invoker: &dyn OperationInvoker,
    factory: &(dyn Fn() -> Pipeline + Send + Sync),
    request: &HttpRequest,
    peer: SocketAddr,
    policies: &RoutePolicies,
    cancellation: &CancellationToken,
) -> Result<(u16, Vec<u8>, BTreeMap<String, String>), DomainError> {
    let now_ms = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX));
    #[cfg(feature = "wss")]
    if let Some(gateway) = policies.wss.as_deref()
        && let Some(upgrade) = gateway.dispatch_upgrade(request, now_ms)
    {
        let upgrade = upgrade?;
        return Ok((upgrade.status, upgrade.body, upgrade.headers));
    }
    #[cfg(feature = "rest")]
    if let Some(reply) = crate::http_redirect::apply(request, policies) {
        return reply;
    }
    #[cfg(feature = "rest")]
    if let Some(reply) = crate::http_redirect::apply_table(&request.path, &policies.redirects) {
        return Ok(reply);
    }
    if let Some((status, text)) = ProtocolMux::handle_admin_probe(&request.path, probe_state(cancellation)) {
        return Ok((status, text.as_bytes().to_vec(), BTreeMap::new()));
    }
    if let Some(error) = mux.observe_h2_frame(&request.body, now_ms) {
        return Err(error);
    }
    if sniff_preface(&request.body) == DetectedProtocol::Http2Cleartext
        && request.body.len() >= 9
        && request.body[3] == 0x03
        && let Some(result) = mux.dispatch_stream_h2(&request.body, now_ms, 0)
    {
        return result.map(|_| (200, Vec::new(), BTreeMap::new()));
    }
    if let Some(reply) = mux.dispatch_http_with_headers(
        &request.method,
        &request.body,
        &request.headers,
        if request.is_http2 {
            crate::HttpTransportVersion::Http2
        } else {
            crate::HttpTransportVersion::Http1
        },
    ) {
        let reply = reply?;
        return Ok((reply.status, reply.body, reply.headers));
    }
    #[cfg(feature = "rest-formats")]
    #[cfg(feature = "auth")]
    let dispatched = crate::formats::dispatch_formats_with_auth(request, policies.auth.as_deref());
    #[cfg(all(feature = "rest-formats", not(feature = "auth")))]
    let dispatched = crate::formats::dispatch_formats(request);
    #[cfg(feature = "rest-formats")]
    if let Some(response) = dispatched {
        let response = response?;
        return Ok((response.status, response.body, response.headers));
    }
    #[cfg(feature = "rest")]
    if let Some(reply) = method_aware_dispatch(mux, request, invoker)? {
        return Ok(reply);
    }
    if let Some(response) = mux.dispatch_http_with(
        &request.method,
        &request.path,
        &request.body,
        &request.headers,
        invoker,
    ) {
        let response = response?;
        return Ok((response.status, response.body, response.headers));
    }
    let digest = fnv_digest(&request.method, &request.path, &request.body);
    let mut id_bytes = [0_u8; 16];
    id_bytes[..8].copy_from_slice(&digest.to_le_bytes());
    let correlation = parse_traceparent(request.headers.get("traceparent").map(String::as_str))
        .map_or_else(
            || CorrelationId::new(Uuid::from_bytes(id_bytes)),
            CorrelationId::new,
        );
    let ctx = CallContext::new(
        TenantScope::Global,
        correlation,
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Public,
    );
    let call = OperationCall {
        operation: format!("{} {}", request.method, request.path),
        payload: request.body.clone(),
        metadata: crate::server_span::ambient_trace_metadata(&request.headers),
    };
    let ip = effective_client_ip(peer, request, &policies.trusted_proxies);
    let view = pipeline_view(&ctx, &call, invoker, request, &ip);
    let output = factory().invoke(view).await?;
    Ok((output.status, output.payload, output.metadata))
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

pub(crate) fn error_body(err: &DomainError) -> Vec<u8> {
    let status = err.kind().http_status();
    let (title, detail, code) = if status >= 500 {
        ("Internal Server Error", "internal server error", "internal_error")
    } else {
        ("Domain Error", err.message(), err.code())
    };
    let title = orion_security::escape_json_string(title);
    let detail = orion_security::escape_json_string(&HeaderSanitize::sanitize_component(detail));
    let code = orion_security::escape_json_string(&HeaderSanitize::sanitize_component(code));
    let backtrace_part = if cfg!(debug_assertions) { err.backtrace().map_or_else(String::new, |trace| format!(",\"backtrace\":\"{}\"", orion_security::escape_json_string(trace))) } else { String::new() };
    format!(
        "{{\"type\":\"about:blank\",\"title\":\"{title}\",\"status\":{status},\"detail\":\"{detail}\",\"code\":\"{code}\"{backtrace_part}}}"
    )
    .into_bytes()
}
pub(crate) fn internal(message: &'static str) -> DomainError { DomainError::new(ErrorKind::Unavailable, "HTTP_SERVER", message) }
