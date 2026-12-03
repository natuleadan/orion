//! Error taxonomy and RFC 9457 `ProblemDetails` response builder for `orion-transport-rest`.

use core::fmt;

use orion_contracts::{DomainError, ErrorKind};

/// REST transport and extractor errors.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RestError {
 /// Route does not exist (`404`).
    NotFound,
 /// Invalid extractor, HPP duplicate, or `ValueTransformer` validation failure (`400`).
    BadRequest(&'static str),
 /// Missing or mismatched `Content-Type` (`415`).
    UnsupportedMediaType,
 /// `Accept` negotiation rejected all available formats (`406`).
    NotAcceptable,
 /// Request target exceeded the configured URI ceiling (`414`).
    UriTooLong,
 /// Header block or continuation exceeded limits (`431`).
    HeadersTooLarge,
 /// Request or response exceeded configured byte limits (`413` / `500`).
    PayloadLimitExceeded,
 /// Rate limit exceeded (`429`).
    RateLimited,
 /// Service temporarily unavailable: breaker open or bulkhead saturated (`503`).
    ServiceUnavailable,
 /// Requested API version was retired (`410`).
    Gone,
 /// `If-Match` precondition failed (`412`).
    PreconditionFailed,
 /// Requested byte range cannot be satisfied (`416`).
    RangeNotSatisfiable,
 /// TLS configuration or handshake error.
    TlsConfigError,
 /// Underlying domain error.
    Domain(DomainError),
}

impl RestError {
 /// Maps the error to an HTTP status code.
    pub const fn status_code(&self) -> u16 {
        match self {
            Self::NotFound => 404,
            Self::BadRequest(_) => 400,
            Self::UnsupportedMediaType => 415,
            Self::NotAcceptable => 406,
            Self::UriTooLong => 414,
            Self::HeadersTooLarge => 431,
            Self::PayloadLimitExceeded => 413,
            Self::RateLimited => 429,
            Self::ServiceUnavailable => 503,
            Self::Gone => 410,
            Self::PreconditionFailed => 412,
            Self::RangeNotSatisfiable => 416,
            Self::TlsConfigError => 500,
            Self::Domain(d) => d.kind().http_status(),
        }
    }

 /// Renders an RFC 9457 `application/problem+json` body without leaking internal backtraces.
    pub fn to_problem_json(&self) -> String {
        let status = self.status_code();
        let (title, detail) = match self {
            Self::NotFound => ("Not Found", "route not found"),
            Self::BadRequest(msg) => ("Bad Request", *msg),
            Self::UnsupportedMediaType => ("Unsupported Media Type", "unsupported content-type"),
            Self::NotAcceptable => ("Not Acceptable", "no acceptable media type"),
            Self::UriTooLong => ("URI Too Long", "request target exceeds limit"),
            Self::HeadersTooLarge => ("Request Header Fields Too Large", "headers exceed limit"),
            Self::PayloadLimitExceeded => ("Payload Too Large", "payload or response exceeds cap"),
            Self::RateLimited => ("Too Many Requests", "rate limit exceeded"),
            Self::ServiceUnavailable => ("Service Unavailable", "service temporarily unavailable"),
            Self::Gone => ("Gone", "requested api version is retired"),
            Self::PreconditionFailed => ("Precondition Failed", "precondition failed"),
            Self::RangeNotSatisfiable => {
                ("Range Not Satisfiable", "requested range not satisfiable")
            }
            Self::TlsConfigError => ("Internal Server Error", "internal server error"),
            Self::Domain(d) => {
                if d.kind() == ErrorKind::Internal {
                    ("Internal Server Error", "internal server error")
                } else {
                    ("Domain Error", d.message())
                }
            }
        };
        format!(r#"{{"type":"about:blank","title":"{title}","status":{status},"detail":"{detail}"}}"#)
    }
}

impl fmt::Display for RestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "rest error ({})", self.status_code())
    }
}

impl std::error::Error for RestError {}

/// Translates external engine error codes into sanitized [`DomainError`].
///
/// Used at the transport boundary so `hyper`/H2/H3 engine failures surface
/// with stable taxonomy instead of leaking engine strings.
#[derive(Debug, Clone, Copy, Default)]
#[non_exhaustive]
pub struct RestErrorTranslator;

impl orion_contracts::ErrorTranslator for RestErrorTranslator {
    fn translate_code(&self, external_code: &str) -> DomainError {
        let normalized = external_code.to_ascii_lowercase();
        if normalized.contains("timeout") || normalized.contains("deadline") {
            DomainError::new(ErrorKind::Timeout, "TRANSLATED_TIMEOUT", "upstream timeout")
        } else if normalized.contains("rate") || normalized.contains("429") || normalized.contains("quota") {
            DomainError::new(ErrorKind::RateLimited, "TRANSLATED_RATE_LIMITED", "upstream rate limited")
        } else if normalized.contains("cancel") {
            DomainError::new(ErrorKind::Cancelled, "TRANSLATED_CANCELLED", "upstream cancelled")
        } else if normalized.contains("unauth") || normalized.contains("401") {
            DomainError::new(ErrorKind::Unauthorized, "TRANSLATED_UNAUTHORIZED", "upstream unauthorized")
        } else {
            DomainError::new(ErrorKind::Internal, "TRANSLATED_EXTERNAL", "upstream failure")
        }
    }
}

impl From<DomainError> for RestError {
    fn from(value: DomainError) -> Self {
        Self::Domain(value)
    }
}
