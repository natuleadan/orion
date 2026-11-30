//! Minimal bounded HTTP/1.1 server used by the composition root.
//!
//! Accepts sockets, parses a single request per connection with strict header
//! and body limits, runs it through the operation pipeline and writes a
//! canonical response. Administrative probes are served without dispatch.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;

use orion_contracts::{
    CancellationToken, CallContext, CorrelationId, DomainError, ErrorKind, OperationCall,
    OperationInvoker, ProjectionRole, ReadConsistency, TenantScope, Uuid,
};
use orion_security::HeaderSanitize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::mux::{ProbeState, ProtocolMux};
use crate::pipeline::{Pipeline, PipelineRequest};

const MAX_HEADER_BYTES: usize = 8 * 1024;
const MAX_BODY_BYTES: usize = 64 * 1024;

/// Parsed HTTP/1.1 request head and bounded body.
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

/// Parses one HTTP/1.1 request from a stream with hard resource bounds.
///
/// # Errors
///
/// Returns [`DomainError`] on malformed heads, unsupported versions or bodies
/// exceeding the bounded body limit.
pub async fn read_request(stream: &mut TcpStream) -> Result<HttpRequest, DomainError> {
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

/// Serves administrative probes on a dedicated listener.
///
/// # Errors
///
/// Returns [`DomainError`] when the admin listener cannot bind or accept.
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
                            _ => ProtocolMux::handle_admin_probe(&request.path, ProbeState::Ready)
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

/// Writes a canonical HTTP/1.1 response and closes the connection.
///
/// # Errors
///
/// Returns [`DomainError`] when the socket cannot be written.
pub async fn write_response(
    stream: &mut TcpStream,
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
        "HTTP/1.1 {status} {reason}\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nconnection: close\r\n",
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

/// Serves the accept loop until cancellation is requested.
///
/// # Errors
///
/// Returns [`DomainError`] when binding or accepting fails.
pub async fn serve_http(
    addr: SocketAddr,
    mux: Arc<ProtocolMux>,
    invoker: Arc<dyn OperationInvoker>,
    factory: Arc<dyn Fn() -> Pipeline + Send + Sync>,
    admission: Option<crate::admission::ConnectionAdmission>,
    cancellation: CancellationToken,
) -> Result<(), DomainError> {
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|_err| internal("bind failed"))?;
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, peer) = accepted.map_err(|_err| internal("accept failed"))?;
                tokio::spawn(handle_connection(
                    stream,
                    peer,
                    Arc::clone(&mux),
                    Arc::clone(&invoker),
                    Arc::clone(&factory),
                    admission.clone(),
                ));
            }
            () = wait_cancelled(&cancellation) => return Ok(()),
        }
    }
}

async fn handle_connection(
    mut stream: TcpStream,
    peer: SocketAddr,
    mux: Arc<ProtocolMux>,
    invoker: Arc<dyn OperationInvoker>,
    factory: Arc<dyn Fn() -> Pipeline + Send + Sync>,
    admission: Option<crate::admission::ConnectionAdmission>,
) {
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
    let response = dispatch(
        mux.as_ref(),
        invoker.as_ref(),
        factory.as_ref(),
        &request,
        peer,
    )
    .await;
    match response {
        Ok((status, body, extra)) => {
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

async fn metrics_body(health: &crate::admission::ProviderVitals) -> (u16, Vec<u8>) {
    use orion_contracts::{HealthProbe, PoolHealthState};

    match health.health().await {
        Ok(snapshot) => {
            let state = match snapshot.state {
                PoolHealthState::Healthy => "healthy",
                PoolHealthState::Degraded => "degraded",
                PoolHealthState::Saturated => "saturated",
                _ => "unknown",
            };
            (
                200,
                format!(
                    "{{\"state\":\"{state}\",\"utilization_pct\":{},\"errors\":{}}}",
                    snapshot.utilization_pct,
                    health.recorded_failures()
                )
                .into_bytes(),
            )
        }
        Err(_) => (503, b"{\"error\":\"health unavailable\"}".to_vec()),
    }
}

async fn wait_cancelled(token: &CancellationToken) {
    while !token.is_cancelled() {
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
}

async fn dispatch(
    mux: &ProtocolMux,
    invoker: &dyn OperationInvoker,
    factory: &(dyn Fn() -> Pipeline + Send + Sync),
    request: &HttpRequest,
    peer: SocketAddr,
) -> Result<(u16, Vec<u8>, BTreeMap<String, String>), DomainError> {
    if let Some((status, text)) = ProtocolMux::handle_admin_probe(&request.path, ProbeState::Ready) {
        return Ok((status, text.as_bytes().to_vec(), BTreeMap::new()));
    }
    #[cfg(feature = "rest-formats")]
    if let Some(response) = crate::formats::dispatch_formats(request) {
        let response = response?;
        return Ok((response.status, response.body, response.headers));
    }
    if let Some(response) = mux.dispatch_http(
        &request.method,
        &request.path,
        &request.body,
        &request.headers,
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

fn error_body(err: &DomainError) -> Vec<u8> {
    format!(
        "{{\"error\":{{\"code\":\"{}\",\"message\":\"{}\"}},\"status\":{}}}",
        err.code(),
        err.message(),
        err.kind().http_status()
    )
    .into_bytes()
}

fn fnv_digest(method: &str, path: &str, body: &[u8]) -> u64 {
    let mut acc = 0xcbf2_9ce4_8422_2325_u64;
    for byte in method.bytes().chain(path.bytes()).chain(body.iter().copied()) {
        acc ^= u64::from(byte);
        acc = acc.wrapping_mul(0x100_0000_01b3);
    }
    acc
}

fn bad_request(message: &'static str) -> DomainError {
    DomainError::new(ErrorKind::InvalidInput, "HTTP_BAD_REQUEST", message)
}

fn internal(message: &'static str) -> DomainError {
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
        assert_eq!(head.matches("\r\n").count(), 6);
    }
}
