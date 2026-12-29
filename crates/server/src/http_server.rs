//! Minimal bounded HTTP/1.1 server used by the composition root.
//!
//! Accepts sockets, parses a single request per connection with strict header
//! and body limits, runs it through the operation pipeline and writes a
//! canonical response. Administrative probes are served without dispatch.
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use crate::HttpTransportVersion;
use orion_contracts::{CancellationToken, DomainError, OperationInvoker};
use orion_runtime::HookRegistry;
use tokio::net::TcpListener;
use crate::http_dispatch::{handle_connection_guarded, internal};
use crate::http_drain;
use crate::http_targets::ConnectionTargets;
use orion_mux::mux::ProtocolMux;
use crate::route_policies::RoutePolicies;
use crate::pipeline::Pipeline;
use crate::server_config::ServerTimeouts;
#[path = "admin_server.rs"]
mod admin_server;
pub use admin_server::{serve_admin, serve_admin_with_config, serve_admin_with_stats_reporter};
pub(crate) use admin_server::{
    AdminRuntimeConfig, evaluate_registered_probe, serve_admin_runtime,
};
#[cfg(test)]
pub(crate) use admin_server::serve_admin_with_registry;
#[path = "compression.rs"]
mod compression;
pub(crate) use compression::maybe_compress_response;
pub use crate::http_version::TransportSecurity;
pub(crate) const MAX_BODY_BYTES: usize = 64 * 1024;
pub use orion_mux::http_request::HttpRequest;
/// Parses one HTTP/1.1 request with hard resource bounds.
///
/// # Errors
/// Returns [`DomainError`] on malformed heads or oversized bodies.
pub async fn read_request<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<HttpRequest, DomainError> {
    crate::http_io::read_request_default(stream, |_| MAX_BODY_BYTES).await
}

/// Parses one HTTP/1.1 request resolving the maximum body cap from its path.
///
/// # Errors
/// Returns [`DomainError`] (`PayloadTooLarge` `413` on oversized bodies).
#[cfg(test)]
pub(crate) async fn read_request_with_cap<S, F>(
    stream: &mut S,
    max_body_for: F,
) -> Result<HttpRequest, DomainError>
where
    S: tokio::io::AsyncRead + Unpin,
    F: FnOnce(&str) -> usize,
{
    crate::http_io::read_request_default(stream, max_body_for).await
}

/// Writes a canonical HTTP/1.1 response with default plaintext security posture.
///
/// # Errors
/// Returns [`DomainError`] when the socket cannot be written.
pub async fn write_response<S: tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    status: u16,
    body: &[u8],
    extra: &BTreeMap<String, String>,
) -> Result<(), DomainError> {
    write_response_with_security(stream, status, body, extra, TransportSecurity::Plain).await
}

/// Appends a `Set-Cookie` header value without overwriting earlier cookies.
///
/// Multiple `Set-Cookie` headers cannot be folded with commas per RFC 6265;
/// they are stored newline-separated and emitted as distinct header lines.
pub fn append_set_cookie(headers: &mut BTreeMap<String, String>, cookie: &str) {
    let safe: String = cookie
        .chars()
        .filter(|&ch| ch != '\r' && ch != '\n' && ch != '\0')
        .collect();
    if safe.is_empty() {
        return;
    }
    let existing_key = headers
        .keys()
        .find(|key| key.eq_ignore_ascii_case("set-cookie"))
        .cloned();
    match existing_key {
        Some(key) => {
            if let Some(slot) = headers.get_mut(&key) {
                if !slot.is_empty() {
                    slot.push('\n');
                }
                slot.push_str(&safe);
            }
        }
        None => {
            headers.insert(String::from("set-cookie"), safe);
        }
    }
}

/// Writes a canonical HTTP/1.1 response applying default security headers for `security`.
///
/// # Errors
/// Returns [`DomainError`] when the socket cannot be written.
pub(crate) async fn write_response_with_security<S: tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    status: u16,
    body: &[u8],
    extra: &BTreeMap<String, String>,
    security: TransportSecurity,
) -> Result<(), DomainError> {
    crate::http_io::write_response_with_timeouts(
        stream,
        status,
        body,
        extra,
        security,
        ServerTimeouts::default(),
    )
    .await
}
#[cfg(feature = "h2c")] #[path = "h2c_server.rs"] mod h2c;
#[cfg(feature = "h2c")] #[path = "h2_conn.rs"] mod h2_conn;
#[cfg(feature = "h2c")]
pub(crate) use h2_conn::serve_h2_stream;


/// Binds with `SO_REUSEPORT` (prefork-style shared listeners).
#[cfg(feature = "reuse-port")]
pub(crate) fn bind_reuse_port(addr: SocketAddr) -> Result<TcpListener, DomainError> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(
        Domain::for_address(addr),
        Type::STREAM,
        Some(Protocol::TCP),
    )
    .map_err(|_err| internal("bind failed"))?;
    #[cfg(unix)]
    socket.set_reuse_port(true).map_err(|_err| internal("bind failed"))?;
    socket.set_reuse_address(true).map_err(|_err| internal("bind failed"))?;
    socket.set_nonblocking(true).map_err(|_err| internal("bind failed"))?;
    socket.bind(&addr.into()).map_err(|_err| internal("bind failed"))?;
    socket.listen(1024).map_err(|_err| internal("bind failed"))?;
    TcpListener::from_std(socket.into()).map_err(|_err| internal("bind failed"))
}

/// Serves the TCP accept loop until cancellation.
///
/// # Errors
/// Returns [`DomainError`] on bind or listener setup failure.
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
    #[cfg(feature = "reuse-port")]
    let listener = if policies.reuse_port {
        bind_reuse_port(addr)?
    } else {
        TcpListener::bind(addr)
            .await
            .map_err(|_err| internal("bind failed"))?
    };
    #[cfg(not(feature = "reuse-port"))]
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|_err| internal("bind failed"))?;
    if let Some(hooks) = &hooks {
        let _ready_emitted = hooks.emit_listener_ready_once_with_addr(&addr.to_string());
    }
    let policies = Arc::new(policies);
    let in_flight = orion_runtime::InFlightTracker::new();
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            Some(_joined) = tasks.join_next(), if !tasks.is_empty() => {}
            accepted = crate::tcp_accept::accept_tcp_with_options(&listener, policies.tcp_accept_options, policies.accept_control.as_deref()) => {
                let (mut stream, peer) = accepted;
                let conn_guard = match admission.as_ref().map(crate::admission::ConnectionAdmission::accept) {
                    Some(Ok(guard)) => Some(guard),
                    Some(Err(err)) => {
                        crate::request_hooks::emit_pre_dispatch_rejection(hooks.as_ref(), None, 503, &err);
                        crate::access_log::reject_observed(&mut stream, policies.access_log.as_ref(), None, std::time::Instant::now(), 503, &err, policies.telemetry_gate).await;
                        crate::access_log::graceful_reject_close(&mut stream).await;
                        continue;
                    }
                    None => None,
                };
                let targets = ConnectionTargets {
                    mux: Arc::clone(&mux),
                    invoker: Arc::clone(&invoker),
                    factory: Arc::clone(&factory),
                    admission: admission.clone(),
                    policies: Arc::clone(&policies),
                    cancellation: cancellation.clone(),
                    hooks: hooks.clone(),
                    transport_security: TransportSecurity::Plain,
                    peer_credentials: None,
                };
                let flight_guard = in_flight.enter(format!("http:{peer}"));
                #[cfg(feature = "h2c")]
                tasks.spawn(async move {
                    let _flight_guard = flight_guard;
                    if h2c::is_http2_preface(&stream).await {
                        h2_conn::serve_h2_stream(stream, peer, targets, conn_guard).await;
                    } else {
                        Box::pin(handle_connection_guarded(stream, peer, targets, HttpTransportVersion::Http1, conn_guard)).await;
                    }
                });
                #[cfg(not(feature = "h2c"))]
                tasks.spawn(async move {
                    let _flight_guard = flight_guard;
                    Box::pin(handle_connection_guarded(stream, peer, targets, HttpTransportVersion::Http1, conn_guard)).await;
                });
            }
            () = wait_cancelled(&cancellation) => {
                if let Some(hooks) = &hooks {
                    let _before_emitted = hooks.emit_pre_shutdown_once_with_signal("cancellation");
                }
                http_drain::drain_with_connections(
                    &mux,
                    #[cfg(feature = "wss")]
                    policies.wss.as_deref(),
                    &mut tasks,
                    shutdown_drain_ms,
                    Some(&in_flight),
                    policies.access_log.as_ref().map(|log| log.sink.as_ref()),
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
/// Returns [`DomainError`] on bind or listener setup failure.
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
    token.wait().await;
}
pub(crate) fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        206 => "Partial Content",
        207 => "Multi-Status",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        406 => "Not Acceptable",
        408 => "Request Timeout",
        409 => "Conflict",
        410 => "Gone",
        412 => "Precondition Failed",
        413 => "Content Too Large",
        414 => "URI Too Long",
        415 => "Unsupported Media Type",
        416 => "Range Not Satisfiable",
        422 => "Unprocessable Content",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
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
        assert!(head.contains("\r\nx-content-type-options: nosniff\r\n"));
        assert!(head.contains("\r\nx-frame-options: DENY\r\n"));
        assert!(head.contains("\r\nreferrer-policy: strict-origin-when-cross-origin\r\n"));
        assert!(head.contains("\r\npermissions-policy: geolocation=(), microphone=(), camera=()\r\n"));
        assert!(!head.contains("strict-transport-security"), "plain HTTP omits HSTS: {head}");
        assert_eq!(head.matches("\r\n").count(), 14, "security headers plus cached date and terminator: {head}");
    }

    #[test]
    fn write_response_with_tls_emits_hsts_without_overwriting_extra() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
        let addr = listener.local_addr().expect("addr");
        let reader = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buf = [0_u8; 2_048];
            let read = stream.read(&mut buf).expect("read");
            String::from_utf8_lossy(&buf[..read]).into_owned()
        });
        let client = TcpStream::connect(addr).expect("connect");
        client.set_nonblocking(true).expect("nonblocking");
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
        runtime.block_on(async {
            let mut stream = tokio::net::TcpStream::from_std(client).expect("tokio");
            let extra = BTreeMap::from([(String::from("x-frame-options"), String::from("SAMEORIGIN"))]);
            super::write_response_with_security(&mut stream, 200, b"ok", &extra, super::TransportSecurity::Tls).await.expect("write");
        });
        let head = reader.join().expect("reader");
        assert!(head.contains("\r\nstrict-transport-security: max-age=31536000; includeSubDomains\r\n"), "tls HSTS: {head}");
        assert!(head.contains("\r\nx-frame-options: SAMEORIGIN\r\n"), "caller frame override wins: {head}");
        assert!(!head.contains("\r\nx-frame-options: DENY\r\n"));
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
