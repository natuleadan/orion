//! SSRF-guarded outbound clients, SPKI pinning, UDS peer credentials, and SSE client.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

#[path = "client_trace.rs"]
mod client_trace;

pub use client_trace::{OutboundBreaker, OutboundBreakerState};

use orion_contracts::{DomainError, ErrorKind};
#[cfg(all(unix, feature = "uds"))]
use orion_contracts::PeerCredentials;
use orion_security::{HeaderSanitize, SecurityError, SsrfPolicy};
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
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientTlsConfig {
 /// Optional custom CA bundle PEM bytes.
    pub ca_pem: Option<Vec<u8>>,
 /// Optional SPKI pinning configuration.
    pub spki_pins: Option<PinConfig>,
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
        }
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

    fn fetch_blocking(
        target: &ClientTarget,
        payload: &[u8],
        headers: &BTreeMap<String, String>,
        verb: &str,
        policy: SsrfPolicy,
        audit: &crate::audit_bridge::AuditBridge,
    ) -> Result<(u16, Vec<u8>), DomainError> {
        let ClientTarget::Url(url) = target else {
            return Err(Self::error(
                ErrorKind::InvalidInput,
                "FACADE_UNSUPPORTED_FETCH",
                "unix sockets require a dedicated transport",
            ));
        };
        let (authority, path) = Self::split_url(url)?;
        let addresses: Vec<SocketAddr> = authority.to_socket_addrs().map_err(|_io| {
            Self::error(ErrorKind::Unavailable, "FACADE_DNS_FAILED", "outbound resolution failed")
        })?.collect();
        if addresses.is_empty() {
            return Err(Self::error(
                ErrorKind::Unavailable,
                "FACADE_DNS_EMPTY",
                "outbound resolution returned no addresses",
            ));
        }
        crate::dns_guard::validate_resolved(&addresses, &policy, audit)?;
        let timeout = Duration::from_millis(10_000);
        let mut stream = TcpStream::connect_timeout(&addresses[0], timeout).map_err(|_io| {
            Self::error(ErrorKind::Unavailable, "FACADE_CONNECT_FAILED", "outbound connect failed")
        })?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
        let mut request = format!(
            "{verb} {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\nAccept: */*\r\n"
        );
        for (name, value) in headers {
            request.push_str(name);
            request.push_str(": ");
            request.push_str(value);
            request.push_str("\r\n");
        }
        let declared_length =
            headers.keys().any(|name| name.eq_ignore_ascii_case("content-length"));
        if !declared_length && (!payload.is_empty() || verb != "GET") {
            let _ = write!(request, "Content-Length: {}\r\n", payload.len());
        }
        request.push_str("\r\n");
        stream.write_all(request.as_bytes()).map_err(|_io| {
            Self::error(ErrorKind::Unavailable, "FACADE_WRITE_FAILED", "outbound request failed")
        })?;
        if !payload.is_empty() {
            stream.write_all(payload).map_err(|_io| {
                Self::error(ErrorKind::Unavailable, "FACADE_WRITE_FAILED", "outbound request failed")
            })?;
        }
        let mut received = Vec::new();
        let mut chunk = [0_u8; 8192];
        let cap = 4 * 1024 * 1024;
        while received.len() < cap {
            let read = stream.read(&mut chunk).map_err(|_io| {
                Self::error(ErrorKind::Unavailable, "FACADE_READ_FAILED", "outbound response failed")
            })?;
            if read == 0 {
                break;
            }
            received.extend_from_slice(&chunk[..read]);
        }
        if received.len() >= cap {
            let mut extra = [0_u8; 1];
            match stream.read(&mut extra) {
                Ok(0) => {}
                Ok(_) => {
                    return Err(Self::error(
                        ErrorKind::InvalidInput,
                        "FACADE_RESPONSE_TOO_LARGE",
                        "outbound response exceeds cap",
                    ));
                }
                Err(_) => {
                    return Err(Self::error(
                        ErrorKind::Unavailable,
                        "FACADE_READ_FAILED",
                        "outbound response failed",
                    ));
                }
            }
        }
        let split = received
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .ok_or_else(|| {
                Self::error(ErrorKind::InvalidInput, "FACADE_MALFORMED_RESPONSE", "missing header terminator")
            })?;
        let head = String::from_utf8_lossy(&received[..split]);
        let status = head
            .split_whitespace()
            .nth(1)
            .ok_or_else(|| {
                Self::error(ErrorKind::InvalidInput, "FACADE_MALFORMED_STATUS", "missing status code")
            })?
            .parse::<u16>()
            .map_err(|_e| {
                Self::error(ErrorKind::InvalidInput, "FACADE_MALFORMED_STATUS", "invalid status code")
            })?;
        if (300..400).contains(&status) {
            if let Some(location) = Self::header_value(&head, "location") {
                if HeaderSanitize::validate_location(location).is_err() {
                    return Err(Self::error(
                        ErrorKind::Forbidden,
                        "FACADE_LOCATION_UNSAFE",
                        "outbound Location header rejected by sanitizer",
                    ));
                }
            }
            return Err(Self::error(
                ErrorKind::Forbidden,
                "FACADE_REDIRECT_BLOCKED",
                "outbound redirect rejected by no-follow policy",
            ));
        }
        if status >= 500 {
            return Err(Self::error(
                ErrorKind::Unavailable,
                "FACADE_HTTP_STATUS",
                "outbound response status is a server failure",
            ));
        }
        Ok((status, received[split + 4..].to_vec()))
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
