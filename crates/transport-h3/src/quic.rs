//! Opt-in `quinn` + `h3` + `h3-quinn` QUIC transport wiring.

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

/// Verifies that `quinn`, `h3`, and `h3-quinn` are linked when `feature = "http3"` is enabled.
#[must_use]
pub fn default_alpn() -> &'static [u8] {
    let _ = std::any::type_name::<quinn::Endpoint>();
    let _ = std::any::type_name::<h3_quinn::Endpoint>();
    let _ = std::any::type_name::<h3::error::Code>();
    QuicStackInfo::default().alpn
}
