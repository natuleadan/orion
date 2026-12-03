//! Connection dispatch: trust resolution, sanitization and pipeline fan-out.
//!
//! Owns everything between the accept loop and the operation pipeline:
//! proxy trust, client-IP resolution, `traceparent` parsing, inbound
//! sanitization, isolated dispatch and response error bodies.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use orion_contracts::{
    CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind, OperationCall,
    OperationInvoker, ProjectionRole, ReadConsistency, TenantScope, Uuid,
};
use orion_security::{HeaderSanitize, ProxyTrust, TrustedCidrs};
use tokio::io::AsyncWriteExt;

use crate::header_sanitize::sanitize_inbound_headers;
use crate::http_probe::probe_state;
use crate::http_server::{HttpRequest, read_request, write_response};
use crate::http_targets::ConnectionTargets;
use crate::http_util::fnv_digest;
use crate::mux::{DetectedProtocol, ProtocolMux, sniff_preface};
use crate::pipeline::{Pipeline, PipelineRequest};
use crate::request_hooks::dispatch_with_hooks;
use crate::route_policies::RoutePolicies;

/// Returns `true` when `peer` falls inside the configured trusted proxy CIDRs.
pub(crate) fn is_trusted_proxy(peer: std::net::IpAddr, proxies: &[String]) -> bool {
    if proxies.is_empty() {
        return false;
    }
    let refs: Vec<&str> = proxies.iter().map(String::as_str).collect();
    TrustedCidrs::try_from(refs.as_slice()).is_ok_and(|cidrs| cidrs.allows(peer))
}

/// Resolves the client IP, trusting `X-Forwarded-For` only from trusted proxies.
pub(crate) fn effective_client_ip(
    peer: SocketAddr,
    request: &HttpRequest,
    proxies: &[String],
) -> String {
    if !is_trusted_proxy(peer.ip(), proxies) {
        return peer.ip().to_string();
    }
    if let Some(forwarded) = request.headers.get("x-forwarded-for") {
        if let Some(first) = forwarded
            .split(',')
            .next()
            .map(str::trim)
            .filter(|hop| !hop.is_empty())
        {
            return String::from(first);
        }
    }
    peer.ip().to_string()
}

/// Parses a W3C `traceparent` header into a trace ID, if valid.
pub(crate) fn parse_traceparent(header: Option<&str>) -> Option<Uuid> {
    let header = header?;
    let mut parts = header.split('-');
    let version = parts.next()?;
    let trace_id = parts.next()?;
    let parent_id = parts.next()?;
    let flags = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if version.len() != 2
        || trace_id.len() != 32
        || parent_id.len() != 16
        || flags.len() != 2
    {
        return None;
    }
    if version == "ff" || !trace_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut id = [0_u8; 16];
    for (i, chunk) in trace_id.as_bytes().chunks(2).enumerate() {
        let text = core::str::from_utf8(chunk).ok()?;
        id[i] = u8::from_str_radix(text, 16).ok()?;
    }
    if id == [0_u8; 16] {
        return None;
    }
    Some(Uuid::from_bytes(id))
}

/// Strips spoofable identity/proxy headers for untrusted peers. Trusted
/// proxies keep their headers so `X-Forwarded-For` survives for client-IP
/// resolution downstream.
fn sanitize_inbound(
    request: &mut HttpRequest,
    peer: SocketAddr,
    policies: &RoutePolicies,
) -> Result<(), DomainError> {
    if is_trusted_proxy(peer.ip(), &policies.trusted_proxies) {
        return Ok(());
    }
    let mut raw: Vec<(String, String)> = std::mem::take(&mut request.headers).into_iter().collect();
    sanitize_inbound_headers(&mut raw, ProxyTrust::Untrusted)?;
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
    let ConnectionTargets {
        mux,
        invoker,
        factory,
        admission: _,
        policies,
        cancellation,
        hooks,
    } = targets;
    let joined = tokio::spawn(async move {
        dispatch_with_hooks(
            mux.as_ref(),
            invoker.as_ref(),
            factory.as_ref(),
            &request,
            peer,
            &policies,
            &cancellation,
            hooks.as_deref(),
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
pub(crate) async fn handle_connection<S>(
    mut stream: S,
    peer: SocketAddr,
    targets: ConnectionTargets,
    version: crate::HttpTransportVersion,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let ConnectionTargets {
        mux,
        invoker,
        factory,
        admission,
        policies,
        cancellation,
        hooks,
    } = targets;
    let socket_guard = match admission.as_ref().map(crate::admission::ConnectionAdmission::accept) {
        Some(Ok(guard)) => Some(guard),
        Some(Err(err)) => {
            let body = error_body(&err);
            let _ = write_response(&mut stream, 503, &body, &BTreeMap::new()).await;
            return;
        }
        None => None,
    };
    let mut request = match tokio::time::timeout(
        std::time::Duration::from_secs(5),
        read_request(&mut stream),
    )
    .await
    {
        Ok(Ok(request)) => request,
        Ok(Err(err)) => {
            let body = error_body(&err);
            let _ = write_response(&mut stream, err.kind().http_status(), &body, &BTreeMap::new()).await;
            return;
        }
        Err(_) => {
            let err = internal("request timeout");
            let body = error_body(&err);
            let _ = write_response(&mut stream, 504, &body, &BTreeMap::new()).await;
            return;
        }
    };
    request.is_http2 = version == crate::HttpTransportVersion::Http2;
    let request_guard = match admission.as_ref().map(crate::admission::ConnectionAdmission::start_request) {
        Some(Ok(guard)) => Some(guard),
        Some(Err(err)) => {
            let body = error_body(&err);
            let _ = write_response(&mut stream, err.kind().http_status(), &body, &BTreeMap::new()).await;
            return;
        }
        None => None,
    };
    if let Err(error) = sanitize_inbound(&mut request, peer, &policies) {
        let body = error_body(&error);
        let _ = write_response(&mut stream, error.kind().http_status(), &body, &BTreeMap::new()).await;
        return;
    }
    let response = dispatch_isolated(
        ConnectionTargets {
            mux,
            invoker,
            factory,
            admission,
            policies,
            cancellation,
            hooks,
        },
        request,
        peer,
    )
    .await;
    match response {
        Ok((status, body, extra)) => {
            if extra.contains_key("upgrade") && body.starts_with(b"HTTP/1.1 ") {
                let _ = stream.write_all(&body).await;
                return;
            }
            let _ = write_response(&mut stream, status, &body, &extra).await;
        }
        Err(err) => {
            let body = error_body(&err);
            let _ = write_response(&mut stream, err.kind().http_status(), &body, &BTreeMap::new()).await;
        }
    }
    drop(request_guard);
    drop(socket_guard);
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
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX));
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
        ProjectionRole::Authenticated,
    );
    let call = OperationCall {
        operation: format!("{} {}", request.method, request.path),
        payload: request.body.clone(),
        metadata: BTreeMap::new(),
    };
    let host = request.headers.get("host").map(String::as_str);
    let ip = effective_client_ip(peer, request, &policies.trusted_proxies);
    let view = PipelineRequest::new(&ctx, &call, invoker, &request.headers, &request.method, &request.path)
        .with_client_ip(&ip);
    let view = match host {
        Some(host) => view.with_host(host),
        None => view,
    };
    let output = factory().invoke(view).await?;
    Ok((output.status, output.payload, output.metadata))
}
pub(crate) fn error_body(err: &DomainError) -> Vec<u8> {
    let code = HeaderSanitize::sanitize_component(err.code());
    let message = HeaderSanitize::sanitize_component(err.message());
    format!(
        "{{\"error\":{{\"code\":\"{}\",\"message\":\"{}\"}},\"status\":{}}}",
        code,
        message,
        err.kind().http_status()
    )
    .into_bytes()
}
pub(crate) fn internal(message: &'static str) -> DomainError {
    DomainError::new(ErrorKind::Unavailable, "HTTP_SERVER", message)
}
