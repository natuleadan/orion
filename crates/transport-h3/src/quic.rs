//! Opt-in `quinn` + `h3` + `h3-quinn` QUIC transport configuration and wiring.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use orion_contracts::{DomainError, ErrorKind};

use crate::BindAddressUdp;

/// Marker descriptor for the active HTTP/3 QUIC stack (`quinn` + `h3` + `h3-quinn`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuicStackInfo {
    /// Supported ALPN protocol identifier.
    pub alpn: &'static [u8],
}

impl Default for QuicStackInfo {
    fn default() -> Self {
        Self { alpn: b"h3" }
    }
}

/// Configuration for a `quinn` QUIC HTTP/3 endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuicEndpointConfig {
    /// UDP bind target.
    pub bind: BindAddressUdp,
    /// ALPN identifier (`b"h3"`).
    pub alpn: &'static [u8],
    /// Maximum QUIC idle timeout in milliseconds.
    pub idle_timeout_ms: u64,
    /// Maximum concurrent bidirectional HTTP/3 streams per connection.
    pub max_concurrent_bidi_streams: u32,
}

impl Default for QuicEndpointConfig {
    fn default() -> Self {
        Self {
            bind: BindAddressUdp {
                addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
            },
            alpn: b"h3",
            idle_timeout_ms: 30_000,
            max_concurrent_bidi_streams: 128,
        }
    }
}

impl QuicEndpointConfig {
    /// Builds a [`quinn::TransportConfig`] enforcing idle timeout and stream concurrency caps.
    ///
    /// # Errors
    /// Returns [`DomainError`] if `idle_timeout_ms` exceeds `quinn::IdleTimeout` bounds.
    pub fn build_transport_config(&self) -> Result<quinn::TransportConfig, DomainError> {
        let mut cfg = quinn::TransportConfig::default();
        let timeout = quinn::IdleTimeout::try_from(Duration::from_millis(self.idle_timeout_ms))
            .map_err(|_e| {
                DomainError::new(
                    ErrorKind::InvalidInput,
                    "ORION_H3_IDLE_TIMEOUT",
                    "QUIC idle timeout exceeds protocol bounds",
                )
            })?;
        cfg.max_idle_timeout(Some(timeout));
        cfg.max_concurrent_bidi_streams(quinn::VarInt::from_u32(self.max_concurrent_bidi_streams));
        Ok(cfg)
    }
}

/// Verifies that `quinn`, `h3`, and `h3-quinn` are linked when `feature = "http3"` is enabled.
#[must_use]
pub fn default_alpn() -> &'static [u8] {
    let _ = std::any::type_name::<quinn::Endpoint>();
    let _ = std::any::type_name::<h3_quinn::Endpoint>();
    let _ = std::any::type_name::<h3::error::Code>();
    QuicStackInfo::default().alpn
}
