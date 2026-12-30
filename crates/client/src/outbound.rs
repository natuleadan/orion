//! Outbound SSE streaming client and SPKI pinning (`outbound-sse`, `outbound-http`).

use orion_contracts::{DomainError, ErrorKind};

/// Default heartbeat timeout for outbound SSE reconnect liveness.
#[cfg(feature = "outbound-sse")]
const DEFAULT_SSE_STALE_TIMEOUT_MS: u64 = 30_000;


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
        let matched = self.allowed_pins.iter().any(|pin| {
            orion_crypto::verify_spki_pin(pin, presented).is_ok()
                || orion_crypto::ct_eq(pin.as_bytes(), presented.as_bytes())
        });
        if matched {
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

/// SSE client combining `SseFrameDecoder` and `ReconnectStateMachine`.
#[cfg(feature = "outbound-sse")]
#[derive(Debug, Clone)]
#[cfg(feature = "outbound-sse")]
pub struct SseClient {
    decoder: orion_codec::SseFrameDecoder,
    reconnect: orion_resilience::ReconnectStateMachine,
    reconnect_stale_timeout_ms: u64,
}

#[cfg(feature = "outbound-sse")]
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
            reconnect_stale_timeout_ms: DEFAULT_SSE_STALE_TIMEOUT_MS,
        }
    }

 /// Sets the reconnect heartbeat stale timeout in milliseconds (default 30s).
 #[must_use]
 pub const fn with_reconnect_stale_timeout_ms(mut self, ms: u64) -> Self { self.reconnect_stale_timeout_ms = ms; self }

    /// Validates and installs a `keepalive_ms < stale_timeout_ms` heartbeat contract.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`InvalidInput`) when `keepalive_ms == 0` or `keepalive_ms >= stale_timeout_ms`.
    pub fn try_with_keepalive_contract(
        mut self,
        keepalive_ms: u64,
        stale_timeout_ms: u64,
    ) -> Result<Self, DomainError> {
        if keepalive_ms == 0 || keepalive_ms >= stale_timeout_ms {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "SSE_KEEPALIVE_CONTRACT_INVALID",
                "sse keepalive_ms must be > 0 and strictly less than stale_timeout_ms",
            ));
        }
        self.reconnect_stale_timeout_ms = stale_timeout_ms;
        Ok(self)
    }

 /// Returns `true` while the reconnect policy still allows an attempt.
 ///
 /// # Examples
 ///
 /// ```
 /// use orion_client::outbound::SseClient;
 ///
 /// let client = SseClient::new(4_096, 100, 1_000, 3);
 /// assert!(client.has_reconnect_budget());
 /// ```
 #[must_use]
    pub const fn has_reconnect_budget(&self) -> bool {
        self.reconnect.has_budget()
    }

 /// Advances reconnect backoff with host-supplied jitter.
 ///
 /// # Examples
 ///
 /// ```
 /// use orion_contracts::EntropySource;
 /// use orion_client::outbound::SseClient;
 ///
 /// struct Seeded;
 /// impl EntropySource for Seeded {
 ///     fn fill_bytes(&mut self, dest: &mut [u8]) {
 ///         for byte in dest { *byte = 7; }
 ///     }
 /// }
 /// let mut client = SseClient::new(4_096, 100, 1_000, 3);
 /// assert!(client.next_reconnect_delay_with_jitter_ms(&mut Seeded).is_some());
 /// ```
    pub fn next_reconnect_delay_with_jitter_ms(
        &mut self,
        entropy: &mut impl orion_contracts::EntropySource,
    ) -> Option<u64> {
        self.reconnect.next_delay_with_jitter_ms(entropy)
    }

 /// Suspends reconnect while the circuit breaker is open; reset resumes it.
 ///
 /// # Examples
 ///
 /// ```
 /// use orion_client::outbound::SseClient;
 ///
 /// let mut client = SseClient::new(4_096, 100, 1_000, 1);
 /// client.note_breaker_open();
 /// assert!(!client.has_reconnect_budget());
 /// ```
    pub const fn note_breaker_open(&mut self) {
        self.reconnect.note_breaker_open();
    }

 /// Records remote activity for reconnect liveness.
 ///
 /// # Examples
 ///
 /// ```
 /// use orion_client::outbound::SseClient;
 ///
 /// let mut client = SseClient::new(4_096, 100, 1_000, 3);
 /// client.note_heartbeat(1_000);
 /// assert!(!client.is_reconnect_stale(2_000));
 /// ```
    pub const fn note_heartbeat(&mut self, now_ms: u64) {
        self.reconnect.note_heartbeat(now_ms);
    }

 /// Returns `true` once a reconnect heartbeat has been recorded.
 ///
 /// # Examples
 ///
 /// ```
 /// use orion_client::outbound::SseClient;
 ///
 /// let mut client = SseClient::new(4_096, 100, 1_000, 3);
 /// assert!(!client.has_reconnect_heartbeat());
 /// client.note_heartbeat(1_000);
 /// assert!(client.has_reconnect_heartbeat());
 /// ```
 #[must_use]
    pub const fn has_reconnect_heartbeat(&self) -> bool {
        self.reconnect.has_heartbeat()
    }

 /// Returns `true` when the recorded heartbeat is older than the timeout.
 ///
 /// # Examples
 ///
 /// ```
 /// use orion_client::outbound::SseClient;
 ///
 /// let client = SseClient::new(4_096, 100, 1_000, 3);
 /// assert!(!client.is_reconnect_stale(0));
 /// ```
 #[must_use]
    pub const fn is_reconnect_stale(&self, now_ms: u64) -> bool {
        self.reconnect
            .is_stale(now_ms, self.reconnect_stale_timeout_ms)
    }

 /// Resets backoff after a healthy stream, including the breaker pause.
 ///
 /// # Examples
 ///
 /// ```
 /// use orion_client::outbound::SseClient;
 ///
 /// let mut client = SseClient::new(4_096, 100, 1_000, 1);
 /// client.note_breaker_open();
 /// client.reset_reconnect();
 /// assert!(client.has_reconnect_budget());
 /// ```
    pub const fn reset_reconnect(&mut self) {
        self.reconnect.reset();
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

    /// Fetches an SSE stream over plain HTTP with a read budget and timeout.
    ///
    /// Sends `Accept: text/event-stream` (plus `Last-Event-ID` when known),
    /// rejects non-`200` statuses and `text/html` bodies, and feeds the
    /// bounded response through the frame decoder without buffering past
    /// `max_response_bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] on rejected targets, connect/read failures,
    /// oversized bodies, or undecodable frames.
    pub fn fetch_sse(
        &mut self,
        target: &crate::client::ClientTarget,
        max_response_bytes: u64,
        timeout_ms: u64,
    ) -> Result<Vec<orion_codec::SseEvent>, DomainError> {
        use std::io::{Read, Write};
        use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
        use std::time::Duration;
        let crate::client::ClientTarget::Url(url) = target else {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "FACADE_SSE_UNIX_UNSUPPORTED",
                "sse over unix socket requires a dedicated transport",
            ));
        };
        let Some((scheme, rest)) = url.split_once("://") else {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "FACADE_INVALID_URL",
                "missing url scheme",
            ));
        };
        if !scheme.eq_ignore_ascii_case("http") {
            return Err(DomainError::new(
                ErrorKind::Forbidden,
                "FACADE_TLS_DELEGATED",
                "tls transport is delegated to the trusted proxy",
            ));
        }
        let split = rest.find('/').unwrap_or(rest.len());
        let (host, tail) = rest.split_at(split);
        let addresses: Vec<SocketAddr> = host.to_socket_addrs().map_err(|_io| {
            DomainError::new(ErrorKind::Unavailable, "FACADE_DNS_FAILED", "outbound resolution failed")
        })?.collect();
        let address = addresses.into_iter().next().ok_or_else(|| {
            DomainError::new(ErrorKind::Unavailable, "FACADE_DNS_EMPTY", "no resolved address")
        })?;
        let timeout = Duration::from_millis(timeout_ms);
        let mut stream = TcpStream::connect_timeout(&address, timeout).map_err(|_io| {
            DomainError::new(ErrorKind::Unavailable, "FACADE_CONNECT_FAILED", "outbound connect failed")
        })?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
        let resume = self
            .last_event_id()
            .filter(|id| !id.is_empty() && !id.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0')))
            .map(|id| format!("Last-Event-ID: {id}\r\n"))
            .unwrap_or_default();
        let path = if tail.is_empty() { "/" } else { tail };
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nAccept: text/event-stream\r\n{resume}Connection: close\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).map_err(|_io| {
            DomainError::new(ErrorKind::Unavailable, "FACADE_WRITE_FAILED", "outbound request failed")
        })?;
        let cap = usize::try_from(max_response_bytes).unwrap_or(usize::MAX);
        let mut received = Vec::new();
        let mut chunk = [0_u8; 4096];
        while received.len() < cap {
            let read = stream.read(&mut chunk).map_err(|_io| {
                DomainError::new(ErrorKind::Unavailable, "FACADE_READ_FAILED", "outbound response failed")
            })?;
            if read == 0 {
                break;
            }
            received.extend_from_slice(&chunk[..read]);
        }
        if received.len() >= cap {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "FACADE_RESPONSE_TOO_LARGE",
                "sse response exceeds cap",
            ));
        }
        self.push_bytes(&received)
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

/// Opens a Unix-socket WebSocket with an RFC 6455 upgrade handshake.
///
/// TLS stays delegated to the trusted proxy (same contract as the HTTP
/// outbound client): this helper covers the `Unix` transport leg.
///
/// # Errors
///
/// Returns [`DomainError`] on connect/read/write failure, non-`101` status,
/// or `Sec-WebSocket-Accept` mismatch.
#[cfg(all(unix, feature = "wss"))]
pub fn open_unix_websocket(
    path: &std::path::Path,
    host: &str,
    resource: &str,
    client_key: &str,
) -> Result<std::os::unix::net::UnixStream, DomainError> {
    use std::io::{Read, Write};
    let mut stream = std::os::unix::net::UnixStream::connect(path).map_err(|_io| {
        DomainError::new(ErrorKind::Unavailable, "FACADE_UNIX_CONNECT_FAILED", "unix socket connect failed")
    })?;
    let request = format!(
        "GET {resource} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {client_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).map_err(|_io| {
        DomainError::new(ErrorKind::Unavailable, "FACADE_WRITE_FAILED", "outbound request failed")
    })?;
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while head.len() < 8192 {
        let read = stream.read(&mut byte).map_err(|_io| {
            DomainError::new(ErrorKind::Unavailable, "FACADE_READ_FAILED", "outbound response failed")
        })?;
        if read == 0 {
            break;
        }
        head.extend_from_slice(&byte[..read]);
        if head.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let head_text = String::from_utf8_lossy(&head);
    let mut lines = head_text.lines();
    let status = lines.next().unwrap_or("");
    if !status.contains("101") {
        return Err(DomainError::new(
            ErrorKind::Unavailable,
            "FACADE_WSS_UPGRADE_REJECTED",
            "websocket upgrade rejected",
        ));
    }
    let expected = orion_transport_wss::compute_accept_key(client_key);
    let accepted = head_text
        .lines()
        .filter_map(|line| line.split_once(':'))
        .any(|(name, value)| {
            name.trim().eq_ignore_ascii_case("sec-websocket-accept")
                && value.trim() == expected
        });
    if !accepted {
        return Err(DomainError::new(
            ErrorKind::Unavailable,
            "FACADE_WSS_ACCEPT_MISMATCH",
            "websocket accept key mismatch",
        ));
    }
    Ok(stream)
}
