//! SSRF-guarded outbound clients, SPKI pinning, UDS peer credentials, and SSE client.

use std::path::PathBuf;

use orion_contracts::{DomainError, ErrorKind, PeerCredentials};
use orion_security::{SecurityError, SsrfPolicy};

/// Target endpoint for outbound clients.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClientTarget {
    /// TCP/HTTPS URL target validated by [`SsrfPolicy`].
    Url(String),
    /// Local Unix Domain Socket path (`API10` / local daemon communication).
    Unix(PathBuf),
}

/// SPKI SHA-256 pinning configuration (`sha256/<base64_or_hex>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinConfig {
    /// Allowed SPKI SHA-256 pin fingerprints.
    pub allowed_pins: Vec<String>,
}

impl PinConfig {
    /// Verifies a presented SPKI fingerprint against the configured pin set.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`Forbidden`) if the pin does not match.
    pub fn verify_fingerprint(&self, presented: &str) -> Result<(), DomainError> {
        if self.allowed_pins.iter().any(|p| p == presented) {
            Ok(())
        } else {
            Err(DomainError::new(
                ErrorKind::Forbidden,
                "FACADE_SPKI_PIN_MISMATCH",
                "outbound SPKI pin verification failed",
            ))
        }
    }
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
    tls: ClientTlsConfig,
    allow_unix_sockets: bool,
}

impl OutboundHttpClient {
    /// Creates a hardened [`OutboundHttpClient`] (private IPs and UDS blocked by default).
    pub fn new(ssrf: SsrfPolicy, tls: ClientTlsConfig) -> Self {
        Self {
            ssrf,
            tls,
            allow_unix_sockets: false,
        }
    }

    /// Explicitly permits [`ClientTarget::Unix`] local socket targets.
    #[must_use]
    pub const fn allow_unix_sockets(mut self) -> Self {
        self.allow_unix_sockets = true;
        self
    }

    /// Validates an outbound [`ClientTarget`] before establishing a connection (`API10`).
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if SSRF policy or UDS allowlist rejects the target.
    pub fn validate_target(&self, target: &ClientTarget) -> Result<(), DomainError> {
        match target {
            ClientTarget::Url(url) => self.ssrf.validate_url(url).map_err(DomainError::from),
            ClientTarget::Unix(path) => {
                if !self.allow_unix_sockets {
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
}

/// Safe Unix Domain Socket peer credential extractor (`SO_PEERCRED` / `LOCAL_PEERCRED`).
///
/// # Errors
///
/// Returns [`DomainError`] (`Unauthorized`) if peer credentials cannot be retrieved.
#[cfg(unix)]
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

/// SSE client combining `SseFrameDecoder` and `ReconnectStateMachine`.
#[cfg(feature = "outbound-sse")]
#[derive(Debug, Clone)]
pub struct SseClient {
    decoder: orion_codec::SseFrameDecoder,
    reconnect: orion_resilience::ReconnectStateMachine,
}

#[cfg(feature = "outbound-sse")]
impl SseClient {
    /// Creates an [`SseClient`] with bounded event size and exponential reconnect backoff.
    pub const fn new(
        max_event_bytes: usize,
        base_delay_ms: u64,
        max_delay_ms: u64,
        max_attempts: u32,
    ) -> Self {
        Self {
            decoder: orion_codec::SseFrameDecoder::new(max_event_bytes),
            reconnect: orion_resilience::ReconnectStateMachine::new(
                base_delay_ms,
                max_delay_ms,
                max_attempts,
            ),
        }
    }

    /// Feeds incoming SSE bytes and resets reconnect state upon valid event emission.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if frame decoding fails.
    pub fn push_bytes(&mut self, chunk: &[u8]) -> Result<Vec<orion_codec::SseEvent>, DomainError> {
        let events = self.decoder.push(chunk).map_err(DomainError::from)?;
        if !events.is_empty() {
            self.reconnect.reset();
        }
        Ok(events)
    }

    /// Returns the `Last-Event-ID` for `Reconnect` resume headers.
    pub fn last_event_id(&self) -> Option<&str> {
        self.decoder.last_event_id()
    }

    /// Advances reconnect backoff after a dropped stream.
    pub const fn next_reconnect_delay_ms(&mut self) -> Option<u64> {
        self.reconnect.next_delay_ms()
    }
}
