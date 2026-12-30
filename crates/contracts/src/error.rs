//! Domain error taxonomy and inline `Result` extension helpers.

use core::fmt;

#[cfg(feature = "alloc")]
use alloc::borrow::Cow;
#[cfg(feature = "std")]
use alloc::string::ToString;

/// Canonical error classification aligned with transport status mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
 /// Validation or input error (`422`).
    InvalidInput,
    /// Malformed HTTP protocol or request syntax (`400`).
    BadRequest,
    /// Request header block or header count exceeds configured limits (`431`).
    HeadersTooLarge,
 /// Request payload exceeds configured byte limit (`413`).
    PayloadTooLarge,
 /// Media type not supported (`415`).
    UnsupportedMediaType,
 /// No acceptable representation for the request (`406`).
    NotAcceptable,
 /// Client request timed out (`408`).
    RequestTimeout,
 /// Missing or invalid authentication (`401`).
    Unauthorized,
 /// Authenticated principal lacks permission (`403`).
    Forbidden,
 /// HTTP method or CRUD operation disabled (`405`).
    MethodNotAllowed,
 /// No matching resource for the requested target (`404`).
    NotFound,
 /// Uniqueness conflict (`409`).
    AlreadyExists,
 /// State conflict (`409`).
    Conflict,
 /// Quota or rate limit exceeded (`429`).
    RateLimited,
 /// Downstream or transient unavailability (`503`).
    Unavailable,
 /// Operation timed out (`504`).
    Timeout,
 /// Early data rejected for a non-safe method (`425`).
    TooEarly,
 /// Operation was cancelled (`499`/`503`).
    Cancelled,
 /// Internal invariant failure (`500`).
    Internal,
}

/// Canonical `#![no_std]` machine-readable domain error code constants.
pub mod error_codes {
    /// Input failed validation rules.
    pub const INVALID_INPUT: &str = "INVALID_INPUT";
    /// Malformed HTTP protocol or request syntax.
    pub const BAD_REQUEST: &str = "BAD_REQUEST";
    /// Request header block or header count exceeds configured limits.
    pub const HEADERS_TOO_LARGE: &str = "HEADERS_TOO_LARGE";
    /// Payload violates the declared schema contract.
    pub const SCHEMA_REJECTED: &str = "SCHEMA_REJECTED";
    /// Request or response payload exceeded the configured byte limit.
    pub const PAYLOAD_TOO_LARGE: &str = "PAYLOAD_TOO_LARGE";
    /// Unsupported `Content-Type` or media format.
    pub const UNSUPPORTED_MEDIA_TYPE: &str = "UNSUPPORTED_MEDIA_TYPE";
    /// No acceptable representation for the request.
    pub const NOT_ACCEPTABLE: &str = "NOT_ACCEPTABLE";
    /// Client request did not finish within its read timeout.
    pub const REQUEST_TIMEOUT: &str = "REQUEST_TIMEOUT";
    /// Server rejected replayable early data for this method.
    pub const TOO_EARLY: &str = "TOO_EARLY";
    /// Authentication is required or missing.
    pub const AUTHENTICATION_REQUIRED: &str = "AUTHENTICATION_REQUIRED";
    /// Credentials did not match.
    pub const CREDENTIAL_MISMATCH: &str = "CREDENTIAL_MISMATCH";
    /// Bearer token or session token is invalid or expired.
    pub const TOKEN_REJECTED: &str = "TOKEN_REJECTED";
    /// Authenticated caller lacks required permissions.
    pub const PERMISSION_DENIED: &str = "PERMISSION_DENIED";
    /// HTTP method or CRUD operation is not allowed.
    pub const METHOD_NOT_ALLOWED: &str = "METHOD_NOT_ALLOWED";
    /// Target not found among registered resources.
    pub const NOT_FOUND: &str = "NOT_FOUND";
    /// Uniqueness constraint violation.
    pub const ALREADY_EXISTS: &str = "ALREADY_EXISTS";
    /// Resource state conflict.
    pub const CONFLICT: &str = "CONFLICT";
    /// Caller exceeded configured rate limits.
    pub const THROTTLE_LIMIT_HIT: &str = "THROTTLE_LIMIT_HIT";
    /// Service or downstream dependency is temporarily unavailable.
    pub const UNAVAILABLE: &str = "UNAVAILABLE";
    /// Downstream operation exceeded its budget.
    pub const GATEWAY_TIMEOUT: &str = "GATEWAY_TIMEOUT";
    /// Operation was cancelled before completion.
    pub const CANCELLED: &str = "CANCELLED";
    /// Unexpected internal invariant failure.
    pub const INTERNAL_ERROR: &str = "INTERNAL_ERROR";
    /// Data-layer operation failure.
    pub const STORE_FAILURE: &str = "STORE_FAILURE";
}

impl ErrorKind {
 /// Returns the canonical default error code for this classification.
    #[must_use]
    pub const fn default_code(self) -> &'static str {
        match self {
            Self::InvalidInput => error_codes::INVALID_INPUT,
            Self::BadRequest => error_codes::BAD_REQUEST,
            Self::HeadersTooLarge => error_codes::HEADERS_TOO_LARGE,
            Self::PayloadTooLarge => error_codes::PAYLOAD_TOO_LARGE,
            Self::UnsupportedMediaType => error_codes::UNSUPPORTED_MEDIA_TYPE,
            Self::NotAcceptable => error_codes::NOT_ACCEPTABLE,
            Self::RequestTimeout => error_codes::REQUEST_TIMEOUT,
            Self::TooEarly => error_codes::TOO_EARLY,
            Self::Unauthorized => error_codes::AUTHENTICATION_REQUIRED,
            Self::Forbidden => error_codes::PERMISSION_DENIED,
            Self::MethodNotAllowed => error_codes::METHOD_NOT_ALLOWED,
            Self::NotFound => error_codes::NOT_FOUND,
            Self::AlreadyExists => error_codes::ALREADY_EXISTS,
            Self::Conflict => error_codes::CONFLICT,
            Self::RateLimited => error_codes::THROTTLE_LIMIT_HIT,
            Self::Unavailable => error_codes::UNAVAILABLE,
            Self::Timeout => error_codes::GATEWAY_TIMEOUT,
            Self::Cancelled => error_codes::CANCELLED,
            Self::Internal => error_codes::INTERNAL_ERROR,
        }
    }

 /// Maps the error kind to a canonical HTTP status code.
    pub const fn http_status(self) -> u16 {
        match self {
            Self::InvalidInput => 422,
            Self::BadRequest => 400,
            Self::HeadersTooLarge => 431,
            Self::PayloadTooLarge => 413,
            Self::UnsupportedMediaType => 415,
            Self::NotAcceptable => 406,
            Self::RequestTimeout => 408,
            Self::TooEarly => 425,
            Self::Unauthorized => 401,
            Self::Forbidden => 403,
            Self::MethodNotAllowed => 405,
            Self::NotFound => 404,
            Self::AlreadyExists | Self::Conflict => 409,
            Self::RateLimited => 429,
            Self::Unavailable | Self::Cancelled => 503,
            Self::Timeout => 504,
            Self::Internal => 500,
        }
    }

    /// Returns `true` when this error kind is transient and safe to retry for streams.
    #[must_use]
    pub const fn is_retryable_stream_error(self) -> bool {
        matches!(self, Self::Unavailable | Self::Timeout | Self::RequestTimeout | Self::RateLimited)
    }

    /// Classifies this error kind for RPC wire sanitization (`Domain` vs `Internal`).
    #[must_use]
    pub const fn rpc_class(self) -> RpcErrorClass {
        match self {
            Self::Internal | Self::Unavailable | Self::Timeout | Self::Cancelled => RpcErrorClass::Internal,
            _ => RpcErrorClass::Domain,
        }
    }
}

/// Wire sanitization class distinguishing caller-safe domain faults from internal faults.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RpcErrorClass {
    /// Caller-facing domain or input fault whose code and message may cross the wire.
    Domain,
    /// Server/internal fault whose detail must be scrubbed to a generic message on the wire.
    Internal,
}

/// Owned or static error message without heap requirement in `core` mode.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorText {
 /// Static string slice available in `core` mode.
    Static(&'static str),
 /// Heap-allocated string available when `alloc` is enabled.
    #[cfg(feature = "alloc")]
    Owned(Cow<'static, str>),
}

impl ErrorText {
 /// Returns the underlying string slice.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Static(s) => s,
            #[cfg(feature = "alloc")]
            Self::Owned(s) => s.as_ref(),
        }
    }
}

impl fmt::Display for ErrorText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Backtrace text captured on demand; empty without `std`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum BacktraceText {
    #[cfg(feature = "std")]
    Captured(alloc::sync::Arc<str>),
}

/// Structured domain error shared across all Orion crates.
///
/// Equality includes any attached backtrace: two errors equal in
/// kind, code and message differ when one carries a trace, or
/// when the captured traces differ.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainError {
    kind: ErrorKind,
    code: &'static str,
    message: ErrorText,
    backtrace: Option<BacktraceText>,
}

impl DomainError {
 /// Creates a new [`DomainError`] using [`ErrorKind::default_code`] as the code.
    #[must_use]
    pub const fn from_kind(kind: ErrorKind, message: &'static str) -> Self {
        Self::new(kind, kind.default_code(), message)
    }

 /// Creates a new [`DomainError`] with static code and message.
    pub const fn new(kind: ErrorKind, code: &'static str, message: &'static str) -> Self {
        Self {
            kind,
            code,
            message: ErrorText::Static(message),
            backtrace: None,
        }
    }

 /// Creates a new [`DomainError`] with an allocated message.
    #[cfg(feature = "alloc")]
    pub fn with_owned_message(
        kind: ErrorKind,
        code: &'static str,
        message: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self {
            kind,
            code,
            message: ErrorText::Owned(message.into()),
            backtrace: None,
        }
    }

 /// Returns the error classification.
    #[must_use]
    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// Returns `true` when this error kind represents a transient stream/transport fault
    /// safe to retry under backoff (`Unavailable`, `Timeout`, `RequestTimeout`, `RateLimited`).
    #[must_use]
    pub const fn is_retryable_stream_error(&self) -> bool {
        self.kind.is_retryable_stream_error()
    }

    /// Returns the RPC wire sanitization class for this error.
    #[must_use]
    pub const fn rpc_class(&self) -> RpcErrorClass {
        self.kind.rpc_class()
    }

    /// Returns `(class, code, message)` sanitized for RPC wire responses.
    ///
    /// Internal faults always scrub to `("INTERNAL_ERROR", "internal error")`.
    #[must_use]
    pub fn rpc_sanitized(&self) -> (RpcErrorClass, &'static str, &str) {
        match self.rpc_class() {
            RpcErrorClass::Internal => (RpcErrorClass::Internal, "INTERNAL_ERROR", "internal error"),
            RpcErrorClass::Domain => (RpcErrorClass::Domain, self.code, self.message.as_str()),
        }
    }

 /// Returns the stable machine-readable error code.
    pub const fn code(&self) -> &'static str {
        self.code
    }

 /// Returns the human-readable error message.
    pub fn message(&self) -> &str {
        self.message.as_str()
    }

 /// Returns the attached backtrace text, if one was captured.
    #[must_use]
    pub fn backtrace(&self) -> Option<&str> {
        match &self.backtrace {
            #[cfg(feature = "std")]
            Some(BacktraceText::Captured(text)) => Some(text.as_ref()),
            _ => None,
        }
    }

 /// Attaches already-rendered backtrace text to this error.
    ///
    /// Translation layers that rebuild an error from kind, code
    /// and message use this to carry the original capture across
    /// without capturing a second trace at the rewrite site.
    #[cfg(feature = "std")]
    #[must_use]
    pub fn with_backtrace_text(mut self, text: alloc::string::String) -> Self {
        self.backtrace = Some(BacktraceText::Captured(alloc::sync::Arc::from(text)));
        self
    }

    /// Stores a newly captured trace inside this error value.
    ///
    /// Capture is explicit and on demand: errors cost nothing
    /// until a producer asks for the trace. Serialization helpers
    /// decide whether to expose it (debug builds only).
    #[cfg(feature = "std")]
    #[must_use]
    pub fn with_backtrace(mut self) -> Self {
        self.backtrace = Some(BacktraceText::Captured(alloc::sync::Arc::from(
            std::backtrace::Backtrace::force_capture().to_string(),
        )));
        self
    }
}

impl fmt::Display for DomainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}", self.code, self.message)
    }
}

impl core::error::Error for DomainError {}

/// Stable correlation pair carried by every transport problem response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RequestCorrelation {
    id: u64,
    timestamp_ms: u64,
}

impl RequestCorrelation {
    /// Creates correlation metadata from an explicit identifier and clock reading.
    pub const fn new(id: u64, timestamp_ms: u64) -> Self {
        Self { id, timestamp_ms }
    }

    /// Derives a deterministic correlation from a request fingerprint and clock reading.
    ///
    /// The mix is pure integer arithmetic, so no entropy source or allocator is required.
    pub const fn derive(fingerprint: u64, timestamp_ms: u64) -> Self {
        let mut mixed = fingerprint ^ timestamp_ms.rotate_left(17) ^ 0x9E37_79B9_7F4A_7C15;
        mixed ^= mixed >> 33;
        mixed = mixed.wrapping_mul(0xff51_afd7_ed55_8ccd);
        mixed ^= mixed >> 33;
        Self {
            id: mixed,
            timestamp_ms,
        }
    }

    /// Returns the correlated request identifier.
    pub const fn request_id(self) -> u64 {
        self.id
    }

    /// Returns the clock reading attached to the correlation.
    pub const fn timestamp_ms(self) -> u64 {
        self.timestamp_ms
    }
}

/// Zero-dependency inline error transformation helpers on `Result<T, DomainError>`.
pub trait DomainErrorExt<T> {
 /// Remaps a [`DomainError`] inline without requiring a verbose `match`.
 ///
 /// # Errors
 ///
 /// Returns the transformed [`DomainError`] if `self` is `Err`.
    fn map_domain<F>(self, f: F) -> Result<T, DomainError>
    where
        F: FnOnce(DomainError) -> DomainError;

 /// Filters a [`DomainError`] with a predicate, replacing non-matching errors.
 ///
 /// # Errors
 ///
 /// Returns the original error if `predicate(&err)` is `true`, or `fallback(err)` otherwise.
    fn with_filter<P, F>(self, predicate: P, fallback: F) -> Result<T, DomainError>
    where
        P: FnOnce(&DomainError) -> bool,
        F: FnOnce(DomainError) -> DomainError;
}

impl<T> DomainErrorExt<T> for Result<T, DomainError> {
    fn map_domain<F>(self, f: F) -> Result<T, DomainError>
    where
        F: FnOnce(DomainError) -> DomainError,
    {
        self.map_err(f)
    }

    fn with_filter<P, F>(self, predicate: P, fallback: F) -> Result<T, DomainError>
    where
        P: FnOnce(&DomainError) -> bool,
        F: FnOnce(DomainError) -> DomainError,
    {
        match self {
            Ok(v) => Ok(v),
            Err(e) => {
                if predicate(&e) {
                    Err(e)
                } else {
                    Err(fallback(e))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::DomainError;
    use super::RequestCorrelation;

    #[test]
    fn domain_error_implements_core_error_unconditionally() {
        fn assert_core_error<T: core::error::Error>() {}
        assert_core_error::<DomainError>();
    }

    #[cfg(feature = "std")]
    #[test]
    fn attached_backtrace_is_stored_and_absent_by_default() {
        use super::ErrorKind;
        let plain = DomainError::new(ErrorKind::Internal, "X", "boom");
        assert!(plain.backtrace().is_none(), "no trace without explicit capture");
        let traced = DomainError::new(ErrorKind::Internal, "X", "boom").with_backtrace();
        let trace = traced.backtrace().expect("attached trace present");
        assert!(!trace.is_empty(), "captured trace is not empty");

        let carried = plain.with_backtrace_text(alloc::string::String::from("second site"));
        assert_eq!(carried.backtrace(), Some("second site"), "pre-rendered text attaches verbatim");
    }

    #[test]
    fn correlation_is_deterministic_and_seed_sensitive() {
        let first = RequestCorrelation::derive(42, 1_000);
        let again = RequestCorrelation::derive(42, 1_000);
        let other = RequestCorrelation::derive(43, 1_000);
        let later = RequestCorrelation::derive(42, 1_001);
        assert_eq!(first, again, "same seed and clock yield one correlation");
        assert_eq!(first.timestamp_ms(), 1_000);
        assert_ne!(first.request_id(), other.request_id(), "seed changes identity");
        assert_ne!(first.request_id(), later.request_id(), "clock changes identity");
        assert_eq!(RequestCorrelation::new(7, 9).request_id(), 7);
    }

    #[test]
    fn canonical_error_codes_cover_every_error_kind() {
        use super::{ErrorKind, error_codes};
        let kinds = [
            (ErrorKind::InvalidInput, error_codes::INVALID_INPUT),
            (ErrorKind::BadRequest, error_codes::BAD_REQUEST),
            (ErrorKind::HeadersTooLarge, error_codes::HEADERS_TOO_LARGE),
            (ErrorKind::PayloadTooLarge, error_codes::PAYLOAD_TOO_LARGE),
            (ErrorKind::UnsupportedMediaType, error_codes::UNSUPPORTED_MEDIA_TYPE),
            (ErrorKind::RequestTimeout, error_codes::REQUEST_TIMEOUT),
            (ErrorKind::Unauthorized, error_codes::AUTHENTICATION_REQUIRED),
            (ErrorKind::Forbidden, error_codes::PERMISSION_DENIED),
            (ErrorKind::MethodNotAllowed, error_codes::METHOD_NOT_ALLOWED),
            (ErrorKind::NotFound, error_codes::NOT_FOUND),
            (ErrorKind::AlreadyExists, error_codes::ALREADY_EXISTS),
            (ErrorKind::Conflict, error_codes::CONFLICT),
            (ErrorKind::RateLimited, error_codes::THROTTLE_LIMIT_HIT),
            (ErrorKind::Unavailable, error_codes::UNAVAILABLE),
            (ErrorKind::Timeout, error_codes::GATEWAY_TIMEOUT),
            (ErrorKind::TooEarly, error_codes::TOO_EARLY),
            (ErrorKind::Cancelled, error_codes::CANCELLED),
            (ErrorKind::Internal, error_codes::INTERNAL_ERROR),
        ];
        for (kind, expected) in kinds {
            assert_eq!(kind.default_code(), expected);
            let err = DomainError::from_kind(kind, "msg");
            assert_eq!(err.code(), expected);
            assert_eq!(err.kind(), kind);
        }
    }
}
