//! Opt-in HTTP-to-HTTP proxy adapter forwarding under a path prefix.

use std::collections::BTreeMap;
use std::fmt::Write as _;
#[cfg(all(feature = "grpc", feature = "resilience"))]
use std::sync::Arc;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use orion_contracts::{DomainError, ErrorKind};
#[cfg(all(feature = "grpc", feature = "resilience"))]
use orion_transport_grpc::EndpointResolver;

use crate::mux::{HttpAdapterResponse, HttpProtocolAdapter, MatchPriority};

/// Forwards matching requests to an upstream authority (plain HTTP).
///
/// Fixed mode forwards to one validated bare authority (`host:port`).
/// Resolved mode (features `grpc` and `resilience`) asks an
/// `EndpointResolver` for the
/// current authority list per request and fails over across attempts in
/// resolver order. Response size is bounded by the
/// configured cap and each exchange by a total deadline of `timeout_ms`.
/// Forwarding uses blocking std IO (DNS included), so prefer it for
/// opt-in gateway paths rather than hot async dispatch.
#[derive(Clone)]
pub struct HttpProxyAdapter {
    upstream: String,
    prefix: String,
    timeout_ms: u64,
    max_response_bytes: usize,
    #[cfg(all(feature = "grpc", feature = "resilience"))]
    resolver: Option<Arc<dyn EndpointResolver>>,
    #[cfg(all(feature = "grpc", feature = "resilience"))]
    service_key: String,
}

impl std::fmt::Debug for HttpProxyAdapter {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HttpProxyAdapter")
            .field("upstream", &self.upstream)
            .field("prefix", &self.prefix)
            .field("timeout_ms", &self.timeout_ms)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish_non_exhaustive()
    }
}

fn invalid_upstream() -> DomainError {
    DomainError::new(
        ErrorKind::InvalidInput,
        "HTTP_PROXY_UPSTREAM_INVALID",
        "upstream must be a bare authority (host:port)",
    )
}

fn validate_authority(trimmed: &str) -> bool {
    let port_ok = trimmed
        .rsplit_once(':')
        .is_some_and(|(_, port)| port.parse::<u16>().is_ok());
    !(trimmed.is_empty()
        || trimmed.contains("://")
        || !port_ok
        || trimmed.bytes().any(|b| b <= 0x20 || matches!(b, b'@' | b'/' | b'?' | b'#')))
}

fn normalize_prefix(prefix_raw: &str) -> String {
    let trimmed_prefix = prefix_raw.trim_matches('/');
    if trimmed_prefix.is_empty() {
        String::from("/")
    } else {
        format!("/{trimmed_prefix}")
    }
}

fn upstream_unavailable() -> DomainError {
    DomainError::new(
        ErrorKind::Unavailable,
        "HTTP_PROXY_UPSTREAM_UNAVAILABLE",
        "upstream could not be reached",
    )
}

impl HttpProxyAdapter {
    /// Creates a proxy forwarding `prefix` to `upstream` (`host:port`).
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`HTTP_PROXY_UPSTREAM_INVALID`) when the
    /// upstream authority is malformed.
    pub fn new(
        upstream: impl Into<String>,
        prefix: impl Into<String>,
        timeout_ms: u64,
        max_response_bytes: usize,
    ) -> Result<Self, DomainError> {
        let upstream = upstream.into();
        let trimmed = upstream.trim();
        if !validate_authority(trimmed) {
            return Err(invalid_upstream());
        }
        Ok(Self {
            upstream: String::from(trimmed),
            prefix: normalize_prefix(&prefix.into()),
            timeout_ms: timeout_ms.max(1),
            max_response_bytes: max_response_bytes.max(1),
            #[cfg(all(feature = "grpc", feature = "resilience"))]
            resolver: None,
            #[cfg(all(feature = "grpc", feature = "resilience"))]
            service_key: String::new(),
        })
    }

    /// Creates a proxy resolving its upstreams per request via `resolver`.
    ///
    /// Each exchange resolves `service_key` to a fresh authority list,
    /// validates every authority as a bare `host:port`, then fails over
    /// across attempts in resolver order until one upstream answers.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`HTTP_PROXY_UPSTREAM_INVALID`) when the
    /// service key is empty or carries whitespace/control characters.
    #[cfg(all(feature = "grpc", feature = "resilience"))]
    pub fn with_resolver(
        resolver: Arc<dyn EndpointResolver>,
        service_key: impl Into<String>,
        prefix: impl Into<String>,
        timeout_ms: u64,
        max_response_bytes: usize,
    ) -> Result<Self, DomainError> {
        let service_key = service_key.into();
        if service_key.trim().is_empty() || service_key.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return Err(invalid_upstream());
        }
        Ok(Self {
            upstream: String::new(),
            prefix: normalize_prefix(&prefix.into()),
            timeout_ms: timeout_ms.max(1),
            max_response_bytes: max_response_bytes.max(1),
            resolver: Some(resolver),
            service_key,
        })
    }

    fn remainder(&self, path: &str) -> Option<String> {
        if self.prefix == "/" {
            return Some(String::from(path));
        }
        if path == self.prefix {
            return Some(String::from("/"));
        }
        path.strip_prefix(&self.prefix)
            .and_then(|rest| rest.strip_prefix('/'))
            .map(|rest| format!("/{rest}"))
    }

    fn forward(
        &self,
        method: &str,
        target_path: &str,
        body: &[u8],
        headers: &BTreeMap<String, String>,
    ) -> Result<HttpAdapterResponse, DomainError> {
        let invalid_request = || {
            DomainError::new(
                ErrorKind::InvalidInput,
                "HTTP_PROXY_REQUEST_INVALID",
                "proxy method, target, or header is malformed",
            )
        };
        let method_ok = !method.is_empty()
            && method.bytes().all(|b| b.is_ascii_uppercase() || b == b'-');
        let target_ok = target_path.starts_with('/')
            && target_path.bytes().all(|b| b > 0x20 && b != 0x7F);
        if !method_ok || !target_ok {
            return Err(invalid_request());
        }
        for (name, value) in headers {
            let name_ok = !name.is_empty()
                && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
            let value_ok = !value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0);
            if !name_ok || !value_ok {
                return Err(invalid_request());
            }
        }
        #[cfg(all(feature = "grpc", feature = "resilience"))]
        if self.resolver.is_some() {
            return self.forward_resolved(method, target_path, body, headers);
        }
        self.forward_to(&self.upstream, method, target_path, body, headers)
    }

    #[cfg(all(feature = "grpc", feature = "resilience"))]
    fn forward_resolved(
        &self,
        method: &str,
        target_path: &str,
        body: &[u8],
        headers: &BTreeMap<String, String>,
    ) -> Result<HttpAdapterResponse, DomainError> {
        let Some(resolver) = &self.resolver else {
            return Err(upstream_unavailable());
        };
        let endpoints = resolver.resolve(&self.service_key).map_err(|_status| upstream_unavailable())?;
        if endpoints.is_empty() {
            return Err(upstream_unavailable());
        }
        for endpoint in &endpoints {
            if !validate_authority(endpoint.trim()) {
                return Err(invalid_upstream());
            }
        }
        // Sequential failover in resolver order: a refused connection can
        // complete in ~0 ms, so latency-based picking would re-pick the
        // dead authority. Resolver order is the operator's preference order.
        // Only idempotent methods retry after a partial exchange; a POST or
        // PATCH gets exactly one attempt so it can never execute twice.
        let idempotent = matches!(method, "GET" | "HEAD" | "OPTIONS" | "PUT" | "DELETE");
        let mut last_err = upstream_unavailable();
        for authority in &endpoints {
            match self.forward_to(authority.trim(), method, target_path, body, headers) {
                Ok(response) => return Ok(response),
                Err(err) => {
                    last_err = err;
                    if !idempotent {
                        break;
                    }
                }
            }
        }
        Err(last_err)
    }

    fn forward_to(
        &self,
        upstream: &str,
        method: &str,
        target_path: &str,
        body: &[u8],
        headers: &BTreeMap<String, String>,
    ) -> Result<HttpAdapterResponse, DomainError> {
        let started = std::time::Instant::now();
        let addr = upstream
            .to_socket_addrs()
            .ok()
            .and_then(|mut addrs| addrs.next())
            .ok_or_else(upstream_unavailable)?;
        let timeout = Duration::from_millis(self.timeout_ms);
        let mut stream = TcpStream::connect_timeout(&addr, timeout).map_err(|_err| upstream_unavailable())?;
        stream.set_read_timeout(Some(timeout)).map_err(|_err| upstream_unavailable())?;
        stream.set_write_timeout(Some(timeout)).map_err(|_err| upstream_unavailable())?;
        let mut request = format!("{method} {target_path} HTTP/1.1\r\nHost: {upstream}\r\n");
        for (name, value) in headers {
            let lower = name.to_ascii_lowercase();
            if lower == "host" || lower == "connection" || lower == "content-length" {
                continue;
            }
            let _ignored = writeln!(request, "{lower}: {value}\r");
        }
        if !body.is_empty() || matches!(method, "POST" | "PUT" | "PATCH") {
            let _ignored = writeln!(request, "Content-Length: {}\r", body.len());
        }
        request.push_str("Connection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).map_err(|_err| upstream_unavailable())?;
        stream.write_all(body).map_err(|_err| upstream_unavailable())?;
        let cap = self.max_response_bytes.saturating_add(64 * 1024);
        let mut raw = Vec::new();
        let mut chunk = [0_u8; 8192];
        loop {
            if started.elapsed() > timeout {
                return Err(DomainError::new(
                    ErrorKind::Timeout,
                    "HTTP_PROXY_TIMEOUT",
                    "upstream exchange exceeded its total deadline",
                ));
            }
            let read = stream.read(&mut chunk).map_err(|_err| upstream_unavailable())?;
            if read == 0 {
                break;
            }
            raw.extend_from_slice(&chunk[..read]);
            if raw.len() > cap {
                return Err(DomainError::new(
                    ErrorKind::PayloadTooLarge,
                    "HTTP_PROXY_RESPONSE_TOO_LARGE",
                    "upstream response exceeds maximum size",
                ));
            }
        }
        parse_response(&raw)
    }
}

fn parse_response(raw: &[u8]) -> Result<HttpAdapterResponse, DomainError> {
    let invalid = || DomainError::new(ErrorKind::Internal, "HTTP_PROXY_BAD_RESPONSE", "upstream response is malformed");
    let head_end = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(invalid)?;
    let head = core::str::from_utf8(&raw[..head_end]).map_err(|_err| invalid())?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or_else(invalid)?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .ok_or_else(invalid)?;
    let mut headers = BTreeMap::new();
    let mut chunked = false;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let lower = name.trim().to_ascii_lowercase();
            if lower == "transfer-encoding" && value.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
            if matches!(
                lower.as_str(),
                "connection"
                    | "keep-alive"
                    | "proxy-authenticate"
                    | "proxy-authorization"
                    | "te"
                    | "trailer"
                    | "transfer-encoding"
                    | "upgrade"
                    | "content-length"
            ) {
                continue;
            }
            headers.insert(lower, value.trim().to_owned());
        }
    }
    let mut body = raw[head_end + 4..].to_vec();
    if chunked {
        body = decode_chunked(&body).ok_or_else(invalid)?;
    }
    Ok(HttpAdapterResponse {
        status,
        body,
        headers,
    })
}

fn decode_chunked(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0_usize;
    loop {
        let line_end = data[pos..].windows(2).position(|w| w == b"\r\n")? + pos;
        let size_text = core::str::from_utf8(&data[pos..line_end]).ok()?.trim();
        let size = usize::from_str_radix(size_text.split(';').next()?.trim(), 16).ok()?;
        pos = line_end + 2;
        if size == 0 {
            return Some(out);
        }
        let end = pos.checked_add(size)?;
        out.extend_from_slice(data.get(pos..end)?);
        pos = end;
        if data.get(pos..pos + 2)? != b"\r\n" {
            return None;
        }
        pos += 2;
    }
}

impl HttpProtocolAdapter for HttpProxyAdapter {
    fn name(&self) -> &'static str {
        "http-proxy"
    }

    fn matches_http(&self, method: &str, path: &str, _upgrade: Option<&str>) -> MatchPriority {
        let known = matches!(method, "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS");
        if known && self.remainder(path).is_some() {
            MatchPriority::Fallback
        } else {
            MatchPriority::NoMatch
        }
    }

    fn handle_http(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        headers: &BTreeMap<String, String>,
        _invoker: Option<&dyn orion_contracts::OperationInvoker>,
    ) -> Option<Result<HttpAdapterResponse, DomainError>> {
        let target_path = self.remainder(path)?;
        Some(self.forward(method, &target_path, body, headers))
    }
}

#[cfg(test)]
#[path = "http_proxy_tests.rs"]
mod tests;
