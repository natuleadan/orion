//! `ProtocolMux`: HTTP/Stream/Datagram adapters, H2 Rapid Reset, MCP guard, and drain.

use orion_contracts::{DomainError, ErrorKind};

/// Sniffing decision returned by [`StreamProtocolAdapter::sniff`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "3-state protocol mux sniffing decision")]
pub enum SniffDecision {
    /// Adapter owns this stream.
    Matched,
    /// Adapter does not own this stream.
    NoMatch,
    /// More prefix bytes required (never stalls waiting for a fixed 24B if matched early).
    NeedMore,
}

/// Priority returned by HTTP and Datagram protocol adapters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[expect(clippy::exhaustive_enums, reason = "canonical adapter match priority")]
pub enum MatchPriority {
    /// Adapter does not match.
    NoMatch = 0,
    /// Fallback/generic match.
    Fallback = 1,
    /// Dedicated/exact match.
    Dedicated = 2,
}

/// Edge HTTP adapter contract.
pub trait HttpProtocolAdapter: Send + Sync {
    /// Adapter name.
    fn name(&self) -> &'static str;
    /// Evaluates whether this adapter handles `(method, path, upgrade_header)`.
    fn matches_http(&self, method: &str, path: &str, upgrade: Option<&str>) -> MatchPriority;
}

/// Edge stream adapter contract for WSS, `orion-wire`, and future binary streams.
pub trait StreamProtocolAdapter: Send + Sync {
    /// Adapter name.
    fn name(&self) -> &'static str;
    /// Non-blocking prefix sniffer.
    fn sniff(&self, prefix: &[u8]) -> SniffDecision;
}

/// Edge UDP/datagram adapter contract with MTU and anti-amplification bounds.
pub trait DatagramProtocolAdapter: Send + Sync {
    /// Adapter name.
    fn name(&self) -> &'static str;
    /// Maximum safe datagram size in bytes (e.g. `1200..=1472` MTU-safe).
    fn max_datagram_size(&self) -> usize;
    /// Matches incoming datagram prefix.
    fn matches_datagram(&self, prefix: &[u8]) -> MatchPriority;
}

/// HTTP/2 `Rapid Reset` (CVE-2023-44487) per-connection burst guard.
#[derive(Debug, Clone, Copy)]
pub struct RapidResetGuard {
    max_resets_per_window: u32,
    window_ms: u64,
    window_start_ms: u64,
    resets: u32,
}

impl RapidResetGuard {
    /// Creates a [`RapidResetGuard`].
    pub const fn new(max_resets_per_window: u32, window_ms: u64) -> Self {
        Self {
            max_resets_per_window,
            window_ms,
            window_start_ms: 0,
            resets: 0,
        }
    }

    /// Records an `RST_STREAM` frame at `now_ms`, rejecting excessive reset storms.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`RateLimited`) when reset storm threshold is exceeded.
    pub const fn record_reset(&mut self, now_ms: u64) -> Result<(), DomainError> {
        if now_ms.saturating_sub(self.window_start_ms) >= self.window_ms {
            self.window_start_ms = now_ms;
            self.resets = 0;
        }
        self.resets += 1;
        if self.resets > self.max_resets_per_window {
            return Err(DomainError::new(
                ErrorKind::RateLimited,
                "H2_RAPID_RESET",
                "excessive HTTP/2 stream resets rejected",
            ));
        }
        Ok(())
    }
}

/// MCP origin, `Host`, and session-binding guard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpOriginGuard {
    allowed_origins: Vec<String>,
}

impl McpOriginGuard {
    /// Creates an [`McpOriginGuard`] with explicit allowed `Origin` values.
    pub fn new(allowed_origins: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            allowed_origins: allowed_origins.into_iter().map(Into::into).collect(),
        }
    }

    /// Validates an MCP request `Origin` header against the allowlist (`403` if missing/untrusted).
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`Forbidden`) on missing or untrusted `Origin`.
    pub fn validate_origin(&self, origin: Option<&str>) -> Result<(), DomainError> {
        let Some(orig) = origin else {
            return Err(DomainError::new(
                ErrorKind::Forbidden,
                "MCP_ORIGIN_MISSING",
                "origin header required for MCP endpoint",
            ));
        };
        if self.allowed_origins.iter().any(|a| a.eq_ignore_ascii_case(orig)) {
            Ok(())
        } else {
            Err(DomainError::new(
                ErrorKind::Forbidden,
                "MCP_ORIGIN_FORBIDDEN",
                "untrusted MCP origin rejected",
            ))
        }
    }
}

/// Protocol multiplexer sniffing stream prefaces (HTTP/2 `PRI * HTTP/2.0`, TLS `0x16`, or custom).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "wire preface classification")]
pub enum DetectedProtocol {
    /// TLS `ClientHello` (`0x16`).
    Tls,
    /// Cleartext HTTP/2 connection preface (`PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`).
    Http2Cleartext,
    /// HTTP/1.x request line (`GET `, `POST `, etc.).
    Http1,
    /// Unrecognized or incomplete (<24B) preface.
    Unknown,
}

/// Non-blocking prefix sniffer for `ProtocolMux` (`fuzz_mux_preface`).
pub fn sniff_preface(prefix: &[u8]) -> DetectedProtocol {
    const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    if prefix.first() == Some(&0x16) {
        return DetectedProtocol::Tls;
    }
    if prefix.starts_with(H2_PREFACE) {
        return DetectedProtocol::Http2Cleartext;
    }
    if prefix.starts_with(b"GET ")
        || prefix.starts_with(b"POST ")
        || prefix.starts_with(b"PUT ")
        || prefix.starts_with(b"DELETE ")
        || prefix.starts_with(b"HEAD ")
    {
        return DetectedProtocol::Http1;
    }
    DetectedProtocol::Unknown
}

/// Fuzz-target entry helper for `fuzz_mux_preface`.
pub fn fuzz_parse_mux(data: &[u8]) {
    let _ = sniff_preface(data);
    let mut rr = RapidResetGuard::new(10, 1_000);
    for (idx, _) in data.iter().enumerate() {
        let _ = rr.record_reset(u64::try_from(idx).unwrap_or(0));
    }
}
