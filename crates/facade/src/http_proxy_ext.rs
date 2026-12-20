//! Balanced upstreams, domain gating, and exchange modifiers for
//! [`super::HttpProxyAdapter`].

use std::collections::BTreeMap;
use std::sync::Arc;

use orion_contracts::{DomainError, ErrorKind};

use super::{HttpAdapterResponse, HttpProxyAdapter, invalid_upstream, validate_authority};

/// Mutable exchange view handed to request modifiers before validation.
#[derive(Debug, Clone)]
pub struct ProxyExchange {
    /// Uppercase method token.
    pub method: String,
    /// Target path (with query) after prefix stripping.
    pub target_path: String,
    /// Request headers.
    pub headers: BTreeMap<String, String>,
    /// Request body bytes.
    pub body: Vec<u8>,
}

/// Request modifier hook applied before validation and forwarding.
pub type ProxyRequestModifier = Arc<dyn Fn(&mut ProxyExchange) -> Result<(), DomainError> + Send + Sync>;

/// Response modifier hook applied to the upstream response before it is
/// returned to the client.
pub type ProxyResponseModifier = Arc<dyn Fn(&mut HttpAdapterResponse) -> Result<(), DomainError> + Send + Sync>;


impl HttpProxyAdapter {
    /// Creates a round-robin proxy over `servers` (each a bare
    /// `host:port`), rotating the starting upstream per exchange. Every
    /// authority is validated at build time and its resolved set is
    /// SSRF-checked per request like the single-upstream mode.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`HTTP_PROXY_UPSTREAM_INVALID`) when the
    /// list is empty or any authority is malformed.
    pub fn new_rotating(
        servers: &[String],
        prefix: impl Into<String>,
        timeout_ms: u64,
        max_response_bytes: usize,
    ) -> Result<Self, DomainError> {
        if servers.is_empty() {
            return Err(invalid_upstream());
        }
        let mut validated = Vec::with_capacity(servers.len());
        for server in servers {
            let trimmed = server.trim();
            if !validate_authority(trimmed) {
                return Err(invalid_upstream());
            }
            validated.push(String::from(trimmed));
        }
        let first = validated.first().cloned().unwrap_or_default();
        let mut adapter = Self::new(first, prefix, timeout_ms, max_response_bytes)?;
        adapter.rotating_pool = Some((validated, Arc::new(std::sync::atomic::AtomicUsize::new(0))));
        Ok(adapter)
    }

    /// Creates a round-robin HTTPS proxy over `servers` with a CA bundle.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] under the same conditions as
    /// [`Self::new_rotating`] or when `ca_pem` is empty.
    pub fn new_rotating_https(
        servers: &[String],
        prefix: impl Into<String>,
        timeout_ms: u64,
        max_response_bytes: usize,
        ca_pem: Vec<u8>,
    ) -> Result<Self, DomainError> {
        if ca_pem.is_empty() {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "HTTP_PROXY_TLS_INVALID",
                "https upstream requires a non-empty ca bundle",
            ));
        }
        let mut adapter = Self::new_rotating(servers, prefix, timeout_ms, max_response_bytes)?;
        adapter.tls_ca = Some(ca_pem);
        Ok(adapter)
    }

    /// Restricts forwarding to requests whose `Host` matches `domain`
    /// (hostname comparison, case-insensitive; a domain carrying a port
    /// must match the full authority).
    #[must_use]
    pub fn with_virtual_host(mut self, domain: impl Into<String>) -> Self {
        let domain = domain.into();
        self.virtual_host = (!domain.trim().is_empty()).then(|| domain.trim().to_string());
        self
    }

    /// Installs a request modifier applied before validation/forwarding.
    #[must_use]
    pub fn with_outbound_request_hook(mut self, modifier: ProxyRequestModifier) -> Self {
        self.outbound_hook = Some(modifier);
        self
    }

    /// Installs a response modifier applied to the upstream response.
    #[must_use]
    pub fn with_inbound_response_hook(mut self, modifier: ProxyResponseModifier) -> Self {
        self.inbound_hook = Some(modifier);
        self
    }

    pub(super) fn rotating_authorities(&self) -> Vec<String> {
        match &self.rotating_pool {
            Some((servers, counter)) if !servers.is_empty() => {
                let start = counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst) % servers.len();
                (0..servers.len()).map(|offset| servers[(start + offset) % servers.len()].clone()).collect()
            }
            _ => vec![self.upstream.clone()],
        }
    }

    pub(super) fn apply_response_modifier(&self, response: &mut HttpAdapterResponse) -> Result<(), DomainError> {
        if let Some(modifier) = &self.inbound_hook {
            modifier(response)?;
            let status_ok = (100..=999).contains(&response.status);
            let headers_ok = response.headers.iter().all(|(name, value)| {
                !name.is_empty()
                    && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                    && !value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
            });
            if !status_ok || !headers_ok {
                return Err(DomainError::new(
                    ErrorKind::InvalidInput,
                    "HTTP_PROXY_RESPONSE_INVALID",
                    "response modifier produced an invalid response",
                ));
            }
        }
        Ok(())
    }

}

/// Returns `true` when the `Host` header matches `domain` (full-authority
/// compare when either side carries a port, hostname compare otherwise).
pub(super) fn host_matches_domain(headers: &BTreeMap<String, String>, domain: &str) -> bool {
    let Some(host) = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("host"))
        .map(|(_, value)| value.trim())
    else {
        return false;
    };
    let domain = domain.trim();
    if domain.is_empty() {
        return false;
    }
    let domain_port = orion_security::parse_host_authority(domain).map_or(None, |(name, port)| {
        let _ = name;
        port
    });
    let host_port = orion_security::parse_host_authority(host).map_or(None, |(name, port)| {
        let _ = name;
        port
    });
    let _ = host_port;
    if domain_port.is_some() {
        return host.eq_ignore_ascii_case(domain);
    }
    let host_name = orion_security::parse_host_authority(host).map_or_else(|_err| String::new(), |(name, _port)| name);
    let domain_name = orion_security::parse_host_authority(domain).map_or_else(|_err| String::from(domain), |(name, _port)| name);
    !host_name.is_empty() && host_name.eq_ignore_ascii_case(&domain_name)
}

