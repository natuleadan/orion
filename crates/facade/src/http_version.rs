//! Transport-backed HTTP version, independent of feature gates.

/// Transport security mode controlling TLS-only response headers (such as HSTS).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[expect(clippy::exhaustive_enums, reason = "binary plaintext vs TLS transport posture")]
pub enum TransportSecurity {
    /// Plaintext transport (HTTP/1.1, UDS, admin, h2c): HSTS is omitted.
    #[default]
    Plain,
    /// TLS-terminated transport: HSTS is emitted unless overridden.
    Tls,
}

/// HTTP version negotiated by the transport, never inferred from wire headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "binary HTTP/1 vs HTTP/2 transport version")]
pub enum HttpTransportVersion {
    /// Plain HTTP/1.x listener.
    Http1,
    /// HTTP/2 negotiated by ALPN or h2c preface.
    Http2,
}
