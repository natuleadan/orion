//! Error taxonomy for `orion-security`.

use core::fmt;

use orion_contracts::{DomainError, ErrorKind};

/// Security policy violation errors.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SecurityError {
 /// Host header is missing or outside `AllowedHosts`.
    UntrustedHost,
 /// Target URL or resolved IP is blocked by `SsrfPolicy`.
    SsrfBlocked,
 /// Header or path contains CR, LF, or NUL bytes.
    CrlfInjection,
 /// Text contains forbidden Unicode bidirectional control characters.
    BidiForbidden,
 /// URL syntax or scheme is invalid.
    InvalidUrl,
 /// Webhook HMAC signature is missing, stale, reused, or mismatched.
    InvalidWebhookSignature,
 /// Cookie-authenticated state-changing request failed CSRF validation.
    CsrfRejected,
    /// Trusted internal CIDR is malformed or unsupported.
    InvalidCidr,
    /// More than eight trusted internal CIDRs were supplied.
    TooManyCidrs,
    /// Signed cookie token is malformed or failed HMAC verification.
    InvalidCookieSignature,
    /// Non-safe RPC request carried a missing or disallowed `Content-Type`.
    UnsupportedMediaType,
}

impl fmt::Display for SecurityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UntrustedHost => f.write_str("host header is not in allowlist"),
            Self::SsrfBlocked => f.write_str("outbound target blocked by SSRF policy"),
            Self::CrlfInjection => f.write_str("CRLF or NUL byte rejected"),
            Self::BidiForbidden => f.write_str("bidirectional control character rejected"),
            Self::InvalidUrl => f.write_str("invalid URL syntax or scheme"),
            Self::InvalidWebhookSignature => f.write_str("webhook signature rejected"),
            Self::CsrfRejected => f.write_str("CSRF validation failed"),
            Self::InvalidCidr => f.write_str("invalid trusted internal cidr"),
            Self::TooManyCidrs => f.write_str("too many trusted internal cidrs"),
            Self::InvalidCookieSignature => f.write_str("signed cookie signature rejected"),
            Self::UnsupportedMediaType => f.write_str("unsupported content-type for rpc endpoint"),
        }
    }
}

impl core::error::Error for SecurityError {}

impl From<SecurityError> for DomainError {
    fn from(err: SecurityError) -> Self {
        let (kind, code, msg) = match err {
            SecurityError::UntrustedHost => {
                (ErrorKind::Forbidden, "SEC_UNTRUSTED_HOST", "host header is not allowed")
            }
            SecurityError::SsrfBlocked => {
                (ErrorKind::Forbidden, "SEC_SSRF_BLOCKED", "outbound target blocked by SSRF policy")
            }
            SecurityError::CrlfInjection => {
                (ErrorKind::InvalidInput, "SEC_CRLF_INJECTION", "CRLF or NUL byte rejected")
            }
            SecurityError::BidiForbidden => {
                (ErrorKind::InvalidInput, "SEC_BIDI_FORBIDDEN", "bidirectional control rejected")
            }
            SecurityError::InvalidUrl => {
                (ErrorKind::InvalidInput, "SEC_INVALID_URL", "invalid URL syntax or scheme")
            }
            SecurityError::InvalidWebhookSignature => (
                ErrorKind::Forbidden,
                "SEC_INVALID_WEBHOOK_SIGNATURE",
                "webhook signature rejected",
            ),
            SecurityError::CsrfRejected => {
                (ErrorKind::Forbidden, "SEC_CSRF_REJECTED", "CSRF validation failed")
            }
            SecurityError::InvalidCidr => {
                (ErrorKind::InvalidInput, "SEC_INVALID_CIDR", "invalid trusted internal cidr")
            }
            SecurityError::TooManyCidrs => {
                (ErrorKind::InvalidInput, "SEC_TOO_MANY_CIDRS", "too many trusted internal cidrs")
            }
            SecurityError::InvalidCookieSignature => (
                ErrorKind::Forbidden,
                "SEC_INVALID_COOKIE_SIGNATURE",
                "signed cookie signature rejected",
            ),
            SecurityError::UnsupportedMediaType => (
                ErrorKind::UnsupportedMediaType,
                "SEC_UNSUPPORTED_MEDIA_TYPE",
                "unsupported content-type for rpc endpoint",
            ),
        };
        Self::new(kind, code, msg)
    }
}

#[cfg(test)]
mod tests {
    use super::SecurityError;

    #[test]
    fn security_error_implements_core_error_unconditionally() {
        fn assert_core_error<T: core::error::Error>() {}
        assert_core_error::<SecurityError>();
    }
}
