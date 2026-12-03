//! Transport-backed HTTP version, independent of feature gates.

/// HTTP version negotiated by the transport, never inferred from wire headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "binary HTTP/1 vs HTTP/2 transport version")]
pub enum HttpTransportVersion {
    /// Plain HTTP/1.x listener.
    Http1,
    /// HTTP/2 negotiated by ALPN or h2c preface.
    Http2,
}
