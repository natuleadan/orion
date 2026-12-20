//! SSRF-guarded outbound clients, SPKI pinning, UDS peer credentials, and SSE client.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

#[path = "client_trace.rs"]
mod client_trace;

pub use client_trace::{OutboundBreaker, OutboundBreakerState};

use orion_contracts::{DomainError, ErrorKind};
use orion_security::{SecurityError, SsrfPolicy};
#[cfg(all(unix, feature = "uds"))]
use orion_contracts::PeerCredentials;
use crate::outbound::PinConfig;

use crate::audit_bridge::AuditBridge;

/// Target endpoint for outbound clients.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClientTarget {
 /// TCP/HTTPS URL target validated by [`SsrfPolicy`].
    Url(String),
 /// Local Unix Domain Socket path (`API10` / local daemon communication).
    Unix(PathBuf),
}

/// Sovereign outbound TLS configuration (never exposes `rustls` types).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ClientTlsConfig {
 /// Optional custom CA bundle PEM bytes.
    pub ca_pem: Option<Vec<u8>>,
 /// Optional SPKI pinning configuration.
    pub spki_pins: Option<PinConfig>,
    /// Optional client certificate PEM bytes for mutual TLS. Must be
    /// paired with [`Self::client_key_pem`]; exactly one of the pair
    /// set is rejected at exchange time.
    pub client_cert_pem: Option<Vec<u8>>,
    /// Optional client private key PEM bytes for mutual TLS. Never
    /// rendered by `Debug`.
    pub client_key_pem: Option<Vec<u8>>,
}

impl core::fmt::Debug for ClientTlsConfig {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("ClientTlsConfig")
            .field("ca_pem", &self.ca_pem.as_ref().map(Vec::len))
            .field("spki_pins", &self.spki_pins.is_some())
            .field("client_cert_pem", &self.client_cert_pem.is_some())
            .field("client_key_pem", &"<redacted>")
            .finish()
    }
}

/// Complete outbound response retained for inspection: status,
/// all received header values in wire order, and the decoded body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundResponse {
    /// HTTP status code of the final response.
    pub status: u16,
    /// Received headers as `(name, value)` pairs in wire order with
    /// original casing; repeated names are preserved.
    pub headers: Vec<(String, String)>,
    /// Response body after content-encoding decoding (gzip when the
    /// peer sent it), bounded by the caller's cap.
    pub body: Vec<u8>,
}

impl OutboundResponse {
    /// Returns the first value received for `name` (case-insensitive).
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// Returns every value received for `name` (case-insensitive) in
    /// wire order; multi-valued headers such as `set-cookie` keep all
    /// of their entries.
    #[must_use]
    pub fn header_values(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
            .collect()
    }

    /// Returns `true` when the status is in the 2xx range.
    #[must_use]
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// Client-level defaults merged under per-call values on the pinned
/// HTTP path. An explicit per-call header or query pair always wins
/// over the same-named default; `timeout_ms: 0` in a call selects
/// `default_timeout_ms` when set.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OutboundDefaults {
    /// Headers prepended to every pinned request.
    pub headers: Vec<(String, String)>,
    /// Query pairs appended to every pinned request target.
    pub query_params: Vec<(String, String)>,
    /// `User-Agent` value sent when the call declares none.
    pub user_agent: Option<String>,
    /// Timeout applied when a call passes `timeout_ms == 0`.
    pub default_timeout_ms: u64,
}

/// How the pinned client treats `3xx` responses. The default
    /// never follows: the historical fetch path errors instead.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum RedirectPolicy {
    /// Return or reject redirect responses without following them.
    #[default]
    NoFollow,
    /// Follow at most `max_hops` redirects (re-validating and
    /// re-pinning every hop); `max_hops: 0` behaves as `NoFollow`.
    BoundedFollow {
        /// Maximum number of redirects followed per logical call.
        max_hops: u32,
    },
}

impl RedirectPolicy {
    /// Returns the hop budget, or `None` when redirects are not followed.
    #[must_use]
    pub const fn max_hops(&self) -> Option<u32> {
        match self {
            Self::NoFollow => None,
            Self::BoundedFollow { max_hops } => Some(*max_hops),
        }
    }
}

/// SSRF-enforced outbound HTTP client configuration and pre-flight validator.
#[derive(Debug, Clone)]
pub struct OutboundHttpClient {
    ssrf: SsrfPolicy,
    pub(crate) tls: ClientTlsConfig,
    allow_unix_sockets: bool,
    parent_traceparent: Option<String>,
    parent_tracestate: Option<String>,
    parent_baggage: Option<String>,
    audit: Arc<AuditBridge>,
    breaker: Arc<std::sync::Mutex<client_trace::OutboundBreaker>>,
    pub(crate) defaults: OutboundDefaults,
    pub(crate) interceptors: std::sync::Arc<crate::client_interceptors::OutboundInterceptors>,
    pub(crate) cookie_store: Option<std::sync::Arc<crate::outbound_cookies::OutboundCookieStore>>,
    pub(crate) redirect_policy: RedirectPolicy,
}

impl OutboundHttpClient {
 /// Creates a hardened [`OutboundHttpClient`] (private IPs and UDS blocked by default).
    pub fn new(ssrf: SsrfPolicy, tls: ClientTlsConfig) -> Self {
        Self {
            ssrf,
            tls,
            allow_unix_sockets: false,
            parent_traceparent: None,
            parent_tracestate: None,
            parent_baggage: None,
            audit: Arc::new(AuditBridge::new()),
            breaker: Arc::new(std::sync::Mutex::new(client_trace::OutboundBreaker::default())),
            defaults: OutboundDefaults::default(),
            interceptors: std::sync::Arc::new(crate::client_interceptors::OutboundInterceptors::default()),
            cookie_store: None,
            redirect_policy: RedirectPolicy::default(),
        }
    }

    /// Installs the shared cookie store consulted and updated on
    /// the pinned HTTP path (never on the Unix-socket path).
    #[must_use]
    pub fn with_cookie_store(mut self, store: std::sync::Arc<crate::outbound_cookies::OutboundCookieStore>) -> Self {
        self.cookie_store = Some(store);
        self
    }

    /// Sets how redirect responses are treated on the pinned path.
    #[must_use]
    pub const fn with_redirect_policy(mut self, policy: RedirectPolicy) -> Self {
        self.redirect_policy = policy;
        self
    }

    /// Replaces the client-level defaults merged under per-call values
    /// on the pinned HTTP path (not applied to the Unix-socket path).
    #[must_use]
    pub fn with_defaults(mut self, defaults: OutboundDefaults) -> Self {
        self.defaults = defaults;
        self
    }

    /// Returns the client-level defaults currently configured.
    #[must_use]
    pub const fn defaults(&self) -> &OutboundDefaults {
        &self.defaults
    }

 /// Explicitly permits [`ClientTarget::Unix`] local socket targets.
    #[must_use]
    pub const fn allow_unix_sockets(mut self) -> Self {
        self.allow_unix_sockets = true;
        self
    }

 /// Returns the neutral audit records emitted by rejected targets.
    #[must_use]
    pub fn audit_records(&self) -> Vec<Vec<u8>> {
        self.audit.records()
    }

 /// Returns the digest-chain head of the audit log.
    #[must_use]
    pub fn audit_head(&self) -> Option<[u8; 32]> {
        self.audit.head()
    }

 /// Validates an outbound [`ClientTarget`] before establishing a connection (`API10`).
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] if SSRF policy or UDS allowlist rejects the target.
    pub fn validate_target(&self, target: &ClientTarget) -> Result<(), DomainError> {
        match target {
            ClientTarget::Url(url) => {
                let result = self.ssrf.validate_url(url).map_err(DomainError::from);
                if result.is_err() {
                    self.audit.record_ssrf_block(url, "ssrf_target_rejected");
                }
                result
            }
            ClientTarget::Unix(path) => {
                if !self.allow_unix_sockets {
                    self.audit
                        .record_ssrf_block(&path.to_string_lossy(), "ssrf_unix_rejected");
                    return Err(DomainError::from(SecurityError::SsrfBlocked));
                }
                if path.as_os_str().is_empty() {
                    return Err(DomainError::new(
                        ErrorKind::InvalidInput,
                        "FACADE_UNIX_PATH_EMPTY",
                        "unix socket path must not be empty",
                    ));
                }
                Ok(())
            }
        }
    }

 /// Verifies an SPKI pin when configured in [`ClientTlsConfig`].
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] if SPKI pinning is configured and the presented pin mismatches.
    pub fn verify_spki(&self, presented_pin: &str) -> Result<(), DomainError> {
        if let Some(ref pins) = self.tls.spki_pins {
            pins.verify_fingerprint(presented_pin)?;
        }
        Ok(())
    }

 /// Validates every resolved address against the SSRF policy before connecting.
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] when any resolved address is forbidden.
    pub(crate) fn validate_addresses(&self, addresses: &[SocketAddr]) -> Result<(), DomainError> {
        crate::dns_guard::validate_resolved(addresses, &self.ssrf, self.audit.as_ref())
    }



    pub(crate) fn error(kind: ErrorKind, code: &'static str, message: &'static str) -> DomainError {
        DomainError::new(kind, code, message)
    }
}

/// Safe Unix Domain Socket peer credential extractor (`SO_PEERCRED` / `LOCAL_PEERCRED`).
///
/// # Errors
///
/// Returns [`DomainError`] (`Unauthorized`) if peer credentials cannot be retrieved.
#[cfg(all(unix, feature = "uds"))]
pub fn extract_unix_peer_credentials(
    stream: &tokio::net::UnixStream,
) -> Result<PeerCredentials, DomainError> {
    let cred = stream.peer_cred().map_err(|_e| {
        DomainError::new(
            ErrorKind::Unauthorized,
            "FACADE_PEER_CRED_FAILED",
            "unable to read unix peer credentials",
        )
    })?;
    Ok(PeerCredentials {
        uid: cred.uid(),
        gid: cred.gid(),
        pid: cred.pid(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spki_pins_verify_in_constant_time_with_canonical_forms() {
        let pin = orion_crypto::spki_fingerprint(b"certificate-der");
        let pins = PinConfig {
            allowed_pins: vec![pin.clone()],
        };
        assert!(pins.verify_fingerprint(&pin).is_ok());
        assert!(pins.verify_fingerprint(&pin.to_uppercase()).is_ok());
        let other = orion_crypto::spki_fingerprint(b"other-der");
        assert!(pins.verify_fingerprint(&other).is_err());
        assert!(pins.verify_fingerprint("sha256/short").is_err());
    }

    #[test]
    fn every_resolved_address_is_validated_before_connect() {
        let policy = SsrfPolicy {
            allow_plain_http: true,
            allow_private_ips: false,
            allow_loopback: false,
        };
        let client = OutboundHttpClient::new(policy, ClientTlsConfig::default());
        let public_address = SocketAddr::from(([8, 8, 8, 8], 80));
        let private_address = SocketAddr::from(([127, 0, 0, 1], 8080));
        assert!(client.validate_addresses(&[public_address]).is_ok());
        assert!(client.validate_addresses(&[private_address]).is_err());
        assert!(client
            .validate_addresses(&[public_address, private_address])
            .is_err());
        assert_eq!(client.audit_records().len(), 2);
        assert!(client.audit_head().is_some());
    }
}
