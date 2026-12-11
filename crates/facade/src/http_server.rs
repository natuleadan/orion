//! Minimal bounded HTTP/1.1 server used by the composition root.
//!
//! Accepts sockets, parses a single request per connection with strict header
//! and body limits, runs it through the operation pipeline and writes a
//! canonical response. Administrative probes are served without dispatch.
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use crate::HttpTransportVersion;
use orion_contracts::{CancellationToken, DomainError, OperationInvoker};
use orion_runtime::HookRegistry;
use orion_security::HeaderSanitize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use crate::http_dispatch::{error_body, handle_connection_guarded, internal};
use crate::http_drain;
use crate::http_util::bad_request;
use crate::http_metrics::metrics_body;
use crate::http_probe::probe_state;
use crate::http_targets::ConnectionTargets;
use crate::mux::ProtocolMux;
use crate::route_policies::RoutePolicies;
use crate::pipeline::Pipeline;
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
    /// True when the request arrived over an HTTP/2 transport (ALPN or h2c).
    pub is_http2: bool,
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
        is_http2: false,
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
    serve_admin_with_config(addr, cancellation, metrics, None).await
}

/// Serves admin probes with an explicit probe configuration.
///
/// # Errors
/// Returns [`DomainError`] on bind or accept failure.
pub async fn serve_admin_with_config(
    addr: SocketAddr,
    cancellation: CancellationToken,
    metrics: Option<Arc<crate::admission::ProviderVitals>>,
    config: Option<&crate::mux::ProbeConfig>,
) -> Result<(), DomainError> {
    serve_admin_with_registry(addr, cancellation, metrics, config, None, None, None).await
}

/// Serves admin probes with an optional custom metrics registry.
pub(crate) async fn serve_admin_with_registry(
    addr: SocketAddr,
    cancellation: CancellationToken,
    metrics: Option<Arc<crate::admission::ProviderVitals>>,
    config: Option<&crate::mux::ProbeConfig>,
    registry: Option<Arc<orion_contracts::metrics_registry::InstrumentCatalog>>,
    slo: Option<crate::http_metrics::SloWindow>,
    span_runtime: Option<crate::server_span::SpanRuntime>,
) -> Result<(), DomainError> {
    let default_config = crate::mux::ProbeConfig::new();
    let config = config.unwrap_or(&default_config);
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|_err| internal("admin bind failed"))?;
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (mut stream, _) = accepted.map_err(|_err| internal("admin accept failed"))?;
                match read_request(&mut stream).await {
                    Ok(request) => {
                        let response = if request.path == "/metrics" && request.method == "GET" {
                            {
                                let (status, mut body) = crate::http_metrics::prometheus_body_with(registry.as_deref(), slo);
                                if let Some(runtime) = &span_runtime {
                                    let dropped_name = orion_contracts::observe::SPAN_CHANNEL_DROPPED_TOTAL;
                                    body.extend_from_slice(format!("# HELP {dropped_name} Spans dropped by the bounded batch channel.\n# TYPE {dropped_name} counter\n{dropped_name} {}\n", runtime.dropped_spans()).as_bytes());
                                }
                                (status, body)
                            }
                        } else if request.path == "/metrics" {
                            (405, b"{\"error\":\"method not allowed\"}".to_vec())
                        } else {
                            match metrics.as_ref() {
                                Some(health) if request.path == "/_metrics" => metrics_body(health).await,
                                _ => ProtocolMux::handle_admin_probe_configured(
                                    &request.path,
                                    probe_state(&cancellation),
                                    crate::mux::ProbeScope::Admin,
                                    config,
                                )
                                    .map_or((404, b"{\"error\":\"not found\"}".to_vec()), |(status, text)| {
                                        (status, text.as_bytes().to_vec())
                                    }),
                            }
                        };
                        let mut extra = BTreeMap::new();
                        if request.path == "/metrics" && request.method == "GET" {
                            extra.insert(
                                String::from("content-type"),
                                String::from("text/plain; version=0.0.4; charset=utf-8"),
                            );
                        } else if request.path == "/metrics" {
                            extra.insert(String::from("allow"), String::from("GET"));
                        }
                        let _ = write_response(&mut stream, response.0, &response.1, &extra).await;
                    }
                    Err(err) => {
                        let body = error_body(&err);
                        let _ = write_response(&mut stream, err.kind().http_status(), &body, &BTreeMap::from([(String::from("content-type"), String::from("application/problem+json"))])).await;
                    }
                }
            }
            () = wait_cancelled(&cancellation) => return Ok(()),
        }
    }
}
/// Minimum response size worth compressing (smaller bodies stay identity).
const MIN_COMPRESS_BYTES: usize = 512;

/// Compresses `body` with gzip when enabled, accepted, and worthwhile.
pub(crate) fn maybe_compress_response(
    policies: Option<&crate::route_policies::RoutePolicies>,
    status: u16,
    accept_encoding: Option<&str>,
    extra: &mut BTreeMap<String, String>,
    body: Vec<u8>,
) -> Vec<u8> {
    if !policies.is_some_and(|policies| policies.response_compression)
        || !(200..300).contains(&status)
        || body.len() < MIN_COMPRESS_BYTES
    {
        return body;
    }
    let accepts_gzip =
        accept_encoding.is_some_and(|value| value.to_ascii_lowercase().contains("gzip"));
    if !accepts_gzip {
        return body;
    }
    if extra.keys().any(|name| name.eq_ignore_ascii_case("content-encoding")) {
        return body;
    }
    extra.insert(String::from("content-encoding"), String::from("gzip"));
    orion_codec::gzip_compress(&body)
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
#[cfg(feature = "h2c")] #[path = "h2c_server.rs"] mod h2c;

/// Serves the TCP accept loop until cancellation.
///
/// # Errors
/// Returns [`DomainError`] on bind or accept failure.
#[expect(clippy::too_many_arguments, reason = "listener wiring mirrors the builder")]
pub async fn serve_http_with_drain_ms(
    addr: SocketAddr,
    mux: Arc<ProtocolMux>,
    invoker: Arc<dyn OperationInvoker>,
    factory: Arc<dyn Fn() -> Pipeline + Send + Sync>,
    admission: Option<crate::admission::ConnectionAdmission>,
    policies: RoutePolicies,
    cancellation: CancellationToken,
    hooks: Option<Arc<HookRegistry>>,
    shutdown_drain_ms: u64,
) -> Result<(), DomainError> {
    #[cfg(feature = "wss")]
    if let Some(gateway) = policies.wss.clone() {
        gateway.spawn_keepalive(cancellation.clone());
    }
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|_err| internal("bind failed"))?;
    if let Some(hooks) = &hooks {
        let _ready_emitted = hooks.emit_server_ready_once();
    }
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (mut stream, peer) = accepted.map_err(|_err| internal("accept failed"))?;
                let conn_guard = match admission.as_ref().map(crate::admission::ConnectionAdmission::accept) {
                    Some(Ok(guard)) => Some(guard),
                    Some(Err(err)) => { crate::access_log::reject_observed(&mut stream, policies.access_log.as_ref(), None, std::time::Instant::now(), 503, &err).await; continue; }
                    None => None,
                };
                let targets = ConnectionTargets {
                    mux: Arc::clone(&mux),
                    invoker: Arc::clone(&invoker),
                    factory: Arc::clone(&factory),
                    admission: admission.clone(),
                    policies: policies.clone(),
                    cancellation: cancellation.clone(),
                    hooks: hooks.clone(),
                };
                #[cfg(feature = "h2c")]
                tokio::spawn(async move {
                    if h2c::is_http2_preface(&stream).await {
                        h2c::serve_h2c_connection(stream, peer, targets).await;
                    } else {
                        handle_connection_guarded(stream, peer, targets, HttpTransportVersion::Http1, conn_guard).await;
                    }
                });
                #[cfg(not(feature = "h2c"))]
                tokio::spawn(handle_connection_guarded(stream, peer, targets, HttpTransportVersion::Http1, conn_guard));
            }
            () = wait_cancelled(&cancellation) => {
                if let Some(hooks) = &hooks {
                    let _before_emitted = hooks.emit_before_shutdown_once();
                }
                http_drain::drain(
                    &mux,
                    #[cfg(feature = "wss")]
                    policies.wss.as_deref(),
                    shutdown_drain_ms,
                ).await;
                return Ok(());
            }
        }
    }
}

/// Serves HTTP with the default drain timeout.
///
/// # Errors
///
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
    serve_http_with_drain_ms(addr, mux, invoker, factory, admission, policies, cancellation, hooks, crate::server_config::ServerTimeouts::default().shutdown_drain_ms).await
}

pub(crate) async fn wait_cancelled(token: &CancellationToken) {
    while !token.is_cancelled() {
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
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
    use super::{serve_admin, write_response};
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

    #[test]
    fn metrics_route_serves_prometheus_text_for_get_only() {
        use std::io::Write as _;

        fn raw_request(addr: std::net::SocketAddr, request: &str) -> String {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            let mut stream = loop {
                match TcpStream::connect(addr) {
                    Ok(stream) => break stream,
                    Err(error) if std::time::Instant::now() < deadline => {
                        let _ = error;
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(error) => panic!("connect admin listener: {error}"),
                }
            };
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .expect("read timeout");
            stream.write_all(request.as_bytes()).expect("write request");
            let mut out = Vec::new();
            stream.read_to_end(&mut out).expect("read response");
            String::from_utf8_lossy(&out).into_owned()
        }

        let probe = TcpListener::bind("127.0.0.1:0").expect("bind probe listener");
        let addr = probe.local_addr().expect("probe addr");
        drop(probe);
        let cancellation = orion_contracts::CancellationToken::new();
        let server_token = cancellation.clone();
        let server = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("server runtime");
            runtime.block_on(serve_admin(addr, server_token, None))
        });

        let get = raw_request(addr, "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        assert!(get.starts_with("HTTP/1.1 200"), "GET /metrics status: {get}");
        assert!(
            get.contains("content-type: text/plain; version=0.0.4; charset=utf-8"),
            "GET /metrics content-type: {get}"
        );
        assert!(get.contains("# TYPE orion_http_requests_total counter"), "GET /metrics body: {get}");

        let post = raw_request(addr, "POST /metrics HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        assert!(post.starts_with("HTTP/1.1 405"), "POST /metrics status: {post}");

        cancellation.cancel();
        let joined = server.join().expect("server thread");
        assert!(joined.is_ok(), "admin server stops on cancellation: {joined:?}");
    }

}
