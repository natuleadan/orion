//! Minimal bounded HTTP/1.1 server used by the composition root.
//!
//! Accepts sockets, parses a single request per connection with strict header
//! and body limits, runs it through the operation pipeline and writes a
//! canonical response. Administrative probes are served without dispatch.
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use orion_contracts::{
    CancellationToken, CallContext, CorrelationId, DomainError, ErrorKind, OperationCall,
    OperationInvoker, ProjectionRole, ReadConsistency, TenantScope, Uuid,
};
use orion_runtime::HookRegistry;
use orion_security::HeaderSanitize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use crate::http_drain;
use crate::http_util::{bad_request, fnv_digest};
use crate::http_metrics::metrics_body;
use crate::http_probe::probe_state;
use crate::request_hooks::dispatch_with_hooks;
use crate::http_targets::ConnectionTargets;
use crate::mux::{DetectedProtocol, ProtocolMux, sniff_preface};
use crate::route_policies::RoutePolicies;
use crate::pipeline::{Pipeline, PipelineRequest};
const MAX_HEADER_BYTES: usize = 8 * 1024;
const MAX_BODY_BYTES: usize = 64 * 1024;
/// Parsed HTTP request head and bounded body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    /// HTTP method in upper case.
    pub method: String,
    /// Request target path.
    pub path: String,
    /// Lower-cased header map.
    pub headers: BTreeMap<String, String>,
    /// Raw request body.
    pub body: Vec<u8>,
}
/// Parses one HTTP/1.1 request with hard resource bounds.
///
/// # Errors
/// Returns [`DomainError`] on malformed heads or oversized bodies.
pub async fn read_request<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<HttpRequest, DomainError> {
    let mut buffer = Vec::with_capacity(1024);
    let head_end = loop {
        let mut chunk = [0_u8; 1024];
        let read = stream.read(&mut chunk).await.map_err(|_err| bad_request("read failed"))?;
        if read == 0 {
            return Err(bad_request("empty request"));
        }
        buffer.extend_from_slice(&chunk[..read]);
        if buffer.len() > MAX_HEADER_BYTES {
            return Err(bad_request("header block too large"));
        }
        if let Some(pos) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = std::str::from_utf8(&buffer[..head_end]).map_err(|_err| bad_request("invalid head"))?;
    let mut lines = head.split("\r\n");
    let request_line = lines.next().ok_or_else(|| bad_request("missing request line"))?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().ok_or_else(|| bad_request("missing method"))?;
    let path = parts.next().ok_or_else(|| bad_request("missing path"))?;
    let version = parts.next().unwrap_or("HTTP/1.1");
    if version != "HTTP/1.1" {
        return Err(bad_request("unsupported version"));
    }
    let mut headers = BTreeMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line.split_once(':').ok_or_else(|| bad_request("invalid header"))?;
        headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
    }
    let body_len = headers
        .get("content-length")
        .map(|value| value.parse::<usize>().map_err(|_err| bad_request("invalid length")))
        .transpose()?
        .unwrap_or(0);
    if body_len > MAX_BODY_BYTES {
        return Err(bad_request("body too large"));
    }
    let mut body = buffer[head_end..].to_vec();
    while body.len() < body_len {
        let mut chunk = [0_u8; 1024];
        let read = stream.read(&mut chunk).await.map_err(|_err| bad_request("read failed"))?;
        if read == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..read]);
    }
    body.truncate(body_len);
    Ok(HttpRequest {
        method: method.to_ascii_uppercase(),
        path: path.to_owned(),
        headers,
        body,
    })
}
/// Serves admin probes on a dedicated listener.
///
/// # Errors
/// Returns [`DomainError`] on bind or accept failure.
pub async fn serve_admin(
    addr: SocketAddr,
    cancellation: CancellationToken,
    metrics: Option<Arc<crate::admission::ProviderVitals>>,
) -> Result<(), DomainError> {
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|_err| internal("admin bind failed"))?;
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (mut stream, _) = accepted.map_err(|_err| internal("admin accept failed"))?;
                match read_request(&mut stream).await {
                    Ok(request) => {
                        let response = match metrics.as_ref() {
                            Some(health) if request.path == "/_metrics" => metrics_body(health).await,
                            _ => ProtocolMux::handle_admin_probe_private(
                                &request.path,
                                probe_state(&cancellation),
                                crate::mux::ProbeScope::Admin,
                            )
                                .map_or((404, b"{\"error\":\"not found\"}".to_vec()), |(status, text)| {
                                    (status, text.as_bytes().to_vec())
                                }),
                        };
                        let _ = write_response(&mut stream, response.0, &response.1, &BTreeMap::new()).await;
                    }
                    Err(err) => {
                        let body = error_body(&err);
                        let _ = write_response(&mut stream, err.kind().http_status(), &body, &BTreeMap::new()).await;
                    }
                }
            }
            () = wait_cancelled(&cancellation) => return Ok(()),
        }
    }
}
/// Writes a canonical HTTP/1.1 response.
///
/// # Errors
/// Returns [`DomainError`] when the socket cannot be written.
pub async fn write_response<S: tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    status: u16,
    body: &[u8],
    extra: &BTreeMap<String, String>,
) -> Result<(), DomainError> {
    let reason = reason_phrase(status);
    let content_type = extra
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .map_or_else(
            || String::from("application/json"),
            |(_, value)| HeaderSanitize::sanitize_component(value),
        );
    let content_type = if content_type.is_empty() {
        String::from("application/json")
    } else {
        content_type
    };
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nconnection: close\r\nstrict-transport-security: max-age=31536000; includeSubDomains\r\n",
        body.len()
    );
    for (name, value) in extra {
        if name.eq_ignore_ascii_case("content-type") {
            continue;
        }
        let safe_name = HeaderSanitize::sanitize_component(name);
        let safe_value = HeaderSanitize::sanitize_component(value);
        let _ = write!(head, "{safe_name}: {safe_value}\r\n");
    }
    head.push_str("\r\n");
    stream
        .write_all(head.as_bytes())
        .await
        .map_err(|_err| internal("write failed"))?;
    stream
        .write_all(body)
        .await
        .map_err(|_err| internal("write failed"))?;
    stream.shutdown().await.map_err(|_err| internal("shutdown failed"))?;
    Ok(())
}
/// Serves the TCP accept loop until cancellation.
///
/// # Errors
/// Returns [`DomainError`] on bind or accept failure.
#[expect(clippy::too_many_arguments, reason = "listener wiring mirrors the builder")]
pub async fn serve_http(
    addr: SocketAddr,
    mux: Arc<ProtocolMux>,
    invoker: Arc<dyn OperationInvoker>,
    factory: Arc<dyn Fn() -> Pipeline + Send + Sync>,
    admission: Option<crate::admission::ConnectionAdmission>,
    policies: RoutePolicies,
    cancellation: CancellationToken,
    hooks: Option<Arc<HookRegistry>>,
) -> Result<(), DomainError> {
    #[cfg(feature = "wss")]
    if let Some(gateway) = policies.wss.clone() {
        gateway.spawn_keepalive(cancellation.clone());
    }
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|_err| internal("bind failed"))?;
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, peer) = accepted.map_err(|_err| internal("accept failed"))?;
                let targets = ConnectionTargets {
                    mux: Arc::clone(&mux),
                    invoker: Arc::clone(&invoker),
                    factory: Arc::clone(&factory),
                    admission: admission.clone(),
                    policies: policies.clone(),
                    cancellation: cancellation.clone(),
                    hooks: hooks.clone(),
                };
                tokio::spawn(handle_connection(stream, peer, targets));
            }
            () = wait_cancelled(&cancellation) => {
                http_drain::drain(
                    &mux,
                    #[cfg(feature = "wss")]
                    policies.wss.as_deref(),
                    2_000,
                ).await;
                return Ok(());
            }
        }
    }
}
pub(crate) async fn handle_connection<S>(
    mut stream: S,
    peer: SocketAddr,
    targets: ConnectionTargets,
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
    let request = match tokio::time::timeout(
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
    let request_guard = match admission.as_ref().map(crate::admission::ConnectionAdmission::start_request) {
        Some(Ok(guard)) => Some(guard),
        Some(Err(err)) => {
            let body = error_body(&err);
            let _ = write_response(&mut stream, err.kind().http_status(), &body, &BTreeMap::new()).await;
            return;
        }
        None => None,
    };
    let response = dispatch_with_hooks(
        mux.as_ref(),
        invoker.as_ref(),
        factory.as_ref(),
        &request,
        peer,
        &policies,
        &cancellation,
        hooks.as_deref(),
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
pub(crate) async fn wait_cancelled(token: &CancellationToken) {
    while !token.is_cancelled() {
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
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
    let ctx = CallContext::new(
        TenantScope::Global,
        CorrelationId::new(Uuid::from_bytes(id_bytes)),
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
    let ip = peer.ip().to_string();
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
fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        406 => "Not Acceptable",
        414 => "URI Too Long",
        415 => "Unsupported Media Type",
        431 => "Request Header Fields Too Large",
        409 => "Conflict",
        413 => "Content Too Large",
        410 => "Gone",
        422 => "Unprocessable Content",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Unknown",
    }
}
#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::Read;
    use std::net::{TcpListener, TcpStream};
    use super::write_response;
    #[test]
    fn write_response_sanitizes_names_values_and_content_type() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
        let addr = listener.local_addr().expect("addr");
        let mut extra = BTreeMap::new();
        extra.insert(
            String::from("X-Evil"),
            String::from("1\r\nInjected: 2\u{202e}"),
        );
        extra.insert(
            String::from("Content-Type"),
            String::from("application/json\r\nX: y"),
        );
        let write_extra = extra.clone();
        let reader = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buf = [0_u8; 2_048];
            let read = stream.read(&mut buf).expect("read");
            String::from_utf8_lossy(&buf[..read]).into_owned()
        });
        let client = TcpStream::connect(addr).expect("connect");
        client.set_nonblocking(true).expect("nonblocking");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let mut stream = tokio::net::TcpStream::from_std(client).expect("tokio stream");
            write_response(&mut stream, 200, b"body", &write_extra)
                .await
                .expect("write");
        });
        let head = reader.join().expect("reader");
        assert!(!head.contains("\r\nInjected:"));
        assert!(!head.contains('\u{202e}'));
        assert!(!head.contains("\r\nX: y"));
        assert!(head.contains("content-type: application/jsonX: y\r\ncontent-length: 4"));
        assert!(head.contains("\r\nstrict-transport-security: max-age=31536000; includeSubDomains\r\n"));
        assert_eq!(head.matches("\r\n").count(), 7);
    }

}
