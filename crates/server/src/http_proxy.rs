//! Opt-in HTTP-to-HTTP proxy adapter forwarding under a path prefix.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use orion_contracts::{DomainError, ErrorKind};
#[cfg(all(feature = "grpc", feature = "resilience"))]
use orion_transport_grpc::EndpointResolver;

use orion_runtime::dns_guard::{ProxyUpstreamPolicy, validate_resolved_policy};
use orion_mux::mux::{HttpAdapterResponse, HttpProtocolAdapter, MatchPriority};

#[path = "http_proxy_parse.rs"]
mod parse_impl;
use parse_impl::parse_response;

#[cfg(all(feature = "rest", feature = "tls"))]
#[path = "http_proxy_tls.rs"]
mod tls_impl;

#[path = "http_proxy_ext.rs"]
mod ext;

pub use ext::{ProxyExchange, ProxyRequestModifier, ProxyResponseModifier};

/// Hop-by-hop request/response header names never forwarded by the proxy.
const HOP_BY_HOP: [&str; 10] = [
    "host",
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "content-length",
];

/// Parses `Connection:` header tokens (capped) for hop-by-hop stripping.
/// Whether a remainder path (query already split off) is safe to forward:
/// rooted, no backslash or empty segments, and canonicalizable (dot
/// segments and encoded traversals are rejected, never normalized away).
fn remainder_path_safe(path: &str) -> bool {
    path.starts_with('/')
        && !path.contains('\\')
        && !path.contains("//")
        && orion_security::canonicalize_path(path).is_ok()
}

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
    upstream_policy: ProxyUpstreamPolicy,
    tls_ca: Option<Vec<u8>>,
    rotating_pool: Option<(Vec<String>, Arc<std::sync::atomic::AtomicUsize>)>,
    virtual_host: Option<String>,
    outbound_hook: Option<ProxyRequestModifier>,
    inbound_hook: Option<ProxyResponseModifier>,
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
            upstream_policy: ProxyUpstreamPolicy::PublicOnly,
            tls_ca: None,
            rotating_pool: None,
            virtual_host: None,
            outbound_hook: None,
            inbound_hook: None,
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
            upstream_policy: ProxyUpstreamPolicy::PublicOnly,
            tls_ca: None,
            rotating_pool: None,
            virtual_host: None,
            outbound_hook: None,
            inbound_hook: None,
            resolver: Some(resolver),
            service_key,
        })
    }

    /// Creates an HTTPS proxy forwarding `prefix` to `upstream`
    /// (`host:port`) over TLS with the given CA bundle (PEM). The whole
    /// resolved address set is validated against the upstream policy and
    /// the exchange dials the validated addresses in order; only
    /// idempotent methods retry across addresses.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`HTTP_PROXY_UPSTREAM_INVALID`) when the
    /// authority is malformed or the CA bundle is empty.
    pub fn new_https(
        upstream: impl Into<String>,
        prefix: impl Into<String>,
        timeout_ms: u64,
        max_response_bytes: usize,
        ca_pem: Vec<u8>,
    ) -> Result<Self, DomainError> {
        let mut adapter = Self::new(upstream, prefix, timeout_ms, max_response_bytes)?;
        if ca_pem.is_empty() {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "HTTP_PROXY_TLS_INVALID",
                "https upstream requires a non-empty ca bundle",
            ));
        }
        adapter.tls_ca = Some(ca_pem);
        Ok(adapter)
    }

    /// Sets the upstream address policy (default `PublicOnly`). Every
    /// resolved address is validated against it before connecting; any
    /// blocked address rejects the whole exchange.
    #[must_use]
    pub fn with_upstream_policy(mut self, policy: ProxyUpstreamPolicy) -> Self {
        self.upstream_policy = policy;
        self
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
        let original_real_ip = headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("x-real-ip"))
            .map(|(_, value)| value.clone());
        let mut owned_exchange;
        let (method, target_path, body, headers) = match &self.outbound_hook {
            Some(modifier) => {
                owned_exchange = ProxyExchange {
                    method: String::from(method),
                    target_path: String::from(target_path),
                    headers: headers.clone(),
                    body: body.to_vec(),
                };
                modifier(&mut owned_exchange)?;
                owned_exchange.headers.retain(|name, _| !name.eq_ignore_ascii_case("x-real-ip"));
                if let Some(real_ip) = &original_real_ip {
                    owned_exchange.headers.insert(String::from("x-real-ip"), real_ip.clone());
                }
                (
                    owned_exchange.method.as_str(),
                    owned_exchange.target_path.as_str(),
                    owned_exchange.body.as_slice(),
                    &owned_exchange.headers,
                )
            }
            None => (method, target_path, body, headers),
        };
        let invalid_request = || {
            DomainError::new(
                ErrorKind::InvalidInput,
                "HTTP_PROXY_REQUEST_INVALID",
                "proxy method, target, or header is malformed",
            )
        };
        let method_ok = !method.is_empty()
            && method.bytes().all(|b| b.is_ascii_uppercase() || b == b'-');
        let (path_head, _query) = target_path.split_once('?').unwrap_or((target_path, ""));
        let target_ok = target_path.starts_with('/')
            && target_path.bytes().all(|b| b > 0x20 && b != 0x7F)
            && remainder_path_safe(path_head);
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
            let mut response = self.forward_resolved(method, target_path, body, headers)?;
            self.apply_response_modifier(&mut response)?;
            return Ok(response);
        }
        let authorities = self.rotating_authorities();
        let idempotent = matches!(method, "GET" | "HEAD" | "OPTIONS" | "TRACE" | "QUERY" | "PUT" | "DELETE");
        let mut last_err = upstream_unavailable();
        let mut response = None;
        for authority in &authorities {
            match self.forward_to(authority, method, target_path, body, headers) {
                Ok(found) => {
                    response = Some(found);
                    break;
                }
                Err(error) => {
                    last_err = error;
                    if !idempotent {
                        break;
                    }
                }
            }
        }
        let mut response = response.ok_or(last_err)?;
        self.apply_response_modifier(&mut response)?;
        Ok(response)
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
        let idempotent = matches!(method, "GET" | "HEAD" | "OPTIONS" | "TRACE" | "QUERY" | "PUT" | "DELETE");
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
        let addresses: Vec<std::net::SocketAddr> = match upstream.to_socket_addrs() {
            Ok(addrs) => addrs.collect(),
            Err(_) => Vec::new(),
        };
        if addresses.is_empty() {
            return Err(upstream_unavailable());
        }
        // SSRF guard: validate the whole resolved set, then dial the
        // validated addresses in order (rebinding-safe pinning). The
        // `Host:` header below keeps the original authority.
        let audit = orion_runtime::audit_bridge::AuditBridge::new();
        if validate_resolved_policy(&addresses, &self.upstream_policy, &audit).is_err() {
            return Err(DomainError::new(
                ErrorKind::Forbidden,
                "HTTP_PROXY_UPSTREAM_BLOCKED",
                "upstream address rejected by policy",
            ));
        }
        if self.tls_ca.is_some() {
            #[cfg(all(feature = "rest", feature = "tls"))]
            return self.forward_tls(upstream, &addresses, method, target_path, body, headers);
            #[cfg(not(all(feature = "rest", feature = "tls")))]
            return Err(upstream_unavailable());
        }
        let timeout = Duration::from_millis(self.timeout_ms);
        let mut stream = None;
        let mut last_connect_error = upstream_unavailable();
        for addr in &addresses {
            match TcpStream::connect_timeout(addr, timeout) {
                Ok(connected) => {
                    stream = Some(connected);
                    break;
                }
                Err(err) => {
                    last_connect_error = upstream_unavailable();
                    let _ = err;
                }
            }
        }
        let mut stream = stream.ok_or(last_connect_error)?;
        stream.set_read_timeout(Some(timeout)).map_err(|_err| upstream_unavailable())?;
        stream.set_write_timeout(Some(timeout)).map_err(|_err| upstream_unavailable())?;
        let wire = parse_impl::build_wire_request(method, target_path, upstream, headers, body);
        stream.write_all(&wire).map_err(|_err| upstream_unavailable())?;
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

impl HttpProtocolAdapter for HttpProxyAdapter {
    fn name(&self) -> &'static str {
        "http-proxy"
    }

    fn matches_http(&self, method: &str, path: &str, _upgrade: Option<&str>) -> MatchPriority {
        let known = matches!(method, "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS" | "TRACE" | "CONNECT" | "QUERY");
        if known && self.remainder(path).is_some() {
            MatchPriority::Fallback
        } else {
            MatchPriority::NoMatch
        }
    }

    fn matches_http_headers(&self, headers: &BTreeMap<String, String>) -> bool {
        self.virtual_host.as_ref().is_none_or(|domain| ext::host_matches_domain(headers, domain))
    }

    fn handle_http(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        headers: &BTreeMap<String, String>,
        _invoker: Option<&dyn orion_contracts::OperationInvoker>,
    ) -> Option<Result<HttpAdapterResponse, DomainError>> {
        if self.virtual_host.as_ref().is_some_and(|domain| !ext::host_matches_domain(headers, domain)) {
            return None;
        }
        let target_path = self.remainder(path)?;
        Some(self.forward(method, &target_path, body, headers))
    }
}


#[cfg(test)]
#[path = "http_proxy_tests.rs"]
mod tests;
