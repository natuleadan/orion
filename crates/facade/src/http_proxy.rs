//! Opt-in HTTP-to-HTTP proxy adapter forwarding under a path prefix.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use orion_contracts::{DomainError, ErrorKind};

use crate::mux::{HttpAdapterResponse, HttpProtocolAdapter, MatchPriority};

/// Forwards matching requests to one fixed upstream authority (plain HTTP).
///
/// The upstream is validated as a bare authority (`host:port`) at build
/// time; response size is bounded by the configured cap and the whole
/// exchange by a total deadline of `timeout_ms`. Forwarding uses blocking
/// std IO (DNS included), so prefer it for opt-in gateway paths rather
/// than hot async dispatch.
#[derive(Debug, Clone)]
pub struct HttpProxyAdapter {
    upstream: String,
    prefix: String,
    timeout_ms: u64,
    max_response_bytes: usize,
}

fn invalid_upstream() -> DomainError {
    DomainError::new(
        ErrorKind::InvalidInput,
        "HTTP_PROXY_UPSTREAM_INVALID",
        "upstream must be a bare authority (host:port)",
    )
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
        let port_ok = trimmed
            .rsplit_once(':')
            .is_some_and(|(_, port)| port.parse::<u16>().is_ok());
        if trimmed.is_empty()
            || trimmed.contains("://")
            || !port_ok
            || trimmed
                .bytes()
                .any(|b| b <= 0x20 || matches!(b, b'@' | b'/' | b'?' | b'#'))
        {
            return Err(invalid_upstream());
        }
        let prefix_raw = prefix.into();
        let trimmed_prefix = prefix_raw.trim_matches('/');
        let prefix = if trimmed_prefix.is_empty() {
            String::from("/")
        } else {
            format!("/{trimmed_prefix}")
        };
        Ok(Self {
            upstream: String::from(trimmed),
            prefix,
            timeout_ms: timeout_ms.max(1),
            max_response_bytes: max_response_bytes.max(1),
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
        let started = std::time::Instant::now();
        let addr = self
            .upstream
            .to_socket_addrs()
            .ok()
            .and_then(|mut addrs| addrs.next())
            .ok_or_else(upstream_unavailable)?;
        let timeout = Duration::from_millis(self.timeout_ms);
        let mut stream = TcpStream::connect_timeout(&addr, timeout).map_err(|_err| upstream_unavailable())?;
        stream.set_read_timeout(Some(timeout)).map_err(|_err| upstream_unavailable())?;
        stream.set_write_timeout(Some(timeout)).map_err(|_err| upstream_unavailable())?;
        let mut request = format!("{method} {target_path} HTTP/1.1\r\nHost: {}\r\n", self.upstream);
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
mod tests {
    use std::collections::BTreeMap;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use super::HttpProxyAdapter;
    use crate::mux::HttpProtocolAdapter;

    #[test]
    fn proxy_forwards_under_prefix_and_reports_upstream_response() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind upstream");
        let authority = format!("127.0.0.1:{}", listener.local_addr().expect("addr").port());
        let captured: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
        let captured_writer = Arc::clone(&captured);
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buf = [0_u8; 8192];
            let read = stream.read(&mut buf).expect("read request");
            *captured_writer.lock().expect("capture lock") =
                String::from_utf8_lossy(&buf[..read]).into_owned();
            stream
                .write_all(b"HTTP/1.1 201 Created\r\ncontent-length: 11\r\nx-upstream: yes\r\nconnection: close\r\n\r\nupstream-ok")
                .expect("write response");
        });
        let proxy = HttpProxyAdapter::new(&authority, "/api", 2_000, 1 << 20).expect("proxy");
        let headers = BTreeMap::from([(String::from("x-test"), String::from("1"))]);
        let response = proxy
            .handle_http("GET", "/api/orders?x=1", &[], &headers, None)
            .expect("matches prefix")
            .expect("forward succeeds");
        server.join().expect("server thread");
        assert_eq!(response.status, 201);
        assert_eq!(response.body, b"upstream-ok");
        assert_eq!(response.headers.get("x-upstream").map(String::as_str), Some("yes"));
        let request = captured.lock().expect("capture lock").clone();
        assert!(request.starts_with("GET /orders?x=1 HTTP/1.1"), "prefix stripped: {request}");
        assert!(request.to_ascii_lowercase().contains("x-test: 1"), "headers forwarded: {request}");

        assert!(proxy.handle_http("GET", "/other", &[], &headers, None).is_none());
        let _ = Duration::from_millis(1);
    }

    #[test]
    fn proxy_rejects_malformed_upstream() {
        assert!(HttpProxyAdapter::new("http://127.0.0.1:9000", "/api", 100, 1024).is_err());
        assert!(HttpProxyAdapter::new("127.0.0.1", "/api", 100, 1024).is_err());
        assert!(HttpProxyAdapter::new("127.0.0.1:9000", "/api", 100, 1024).is_ok());
    }
}
