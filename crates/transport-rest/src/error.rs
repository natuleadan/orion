//! Error taxonomy and RFC 9457 `ProblemDetails` response builder for `orion-transport-rest`.

use core::fmt;

use orion_contracts::error::RequestCorrelation;
use orion_contracts::{DomainError, ErrorKind, record_http_error};

use crate::http_types::HttpRequest;

/// REST transport and extractor errors.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RestError {
 /// Route does not exist (`404`).
    NotFound,
    /// Host is not on the configured allowlist (`403`).
    Forbidden,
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
 /// Incomplete client request hit its read deadline (`408`).
    RequestTimeout,
 /// Upstream handler or gateway exceeded its budget (`504`).
    GatewayTimeout,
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

const MAX_PROBLEM_FIELD_BYTES: usize = 4096;

/// Escapes a value for interpolation inside a JSON string literal, stopping
/// before exceeding `MAX_PROBLEM_FIELD_BYTES` and appending `"..."` if truncated.
fn escape_problem_value(value: &str) -> String {
    use core::fmt::Write as _;
    const MARKER: &str = "...";
    let mut escaped = String::with_capacity(value.len().min(MAX_PROBLEM_FIELD_BYTES + MARKER.len()));
    let mut single = String::with_capacity(8);
    for character in value.chars() {
        single.clear();
        match character {
            '"' => single.push_str("\\\""),
            '\\' => single.push_str("\\\\"),
            '\n' => single.push_str("\\n"),
            '\r' => single.push_str("\\r"),
            '\t' => single.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(single, "\\u{:04x}", u32::from(c));
            }
            c => single.push(c),
        }
        if escaped.len().saturating_add(single.len()) > MAX_PROBLEM_FIELD_BYTES {
            escaped.push_str(MARKER);
            return escaped;
        }
        escaped.push_str(&single);
    }
    escaped
}

impl RestError {
 /// Maps the error to an HTTP status code.
    pub const fn status_code(&self) -> u16 {
        match self {
            Self::NotFound => 404,
            Self::Forbidden => 403,
            Self::BadRequest(_) => 400,
            Self::UnsupportedMediaType => 415,
            Self::NotAcceptable => 406,
            Self::UriTooLong => 414,
            Self::HeadersTooLarge => 431,
            Self::PayloadLimitExceeded => 413,
            Self::RateLimited => 429,
            Self::ServiceUnavailable => 503,
            Self::RequestTimeout => 408,
            Self::GatewayTimeout => 504,
            Self::Gone => 410,
            Self::PreconditionFailed => 412,
            Self::RangeNotSatisfiable => 416,
            Self::TlsConfigError => 500,
            Self::Domain(d) => d.kind().http_status(),
        }
    }

    fn parts(&self) -> (u16, &str, &str) {
        let status = self.status_code();
        let (title, detail) = match self {
            Self::NotFound => ("Not Found", "route not found"),
            Self::Forbidden => ("Forbidden", "host not allowed"),
            Self::BadRequest(msg) => ("Bad Request", *msg),
            Self::UnsupportedMediaType => ("Unsupported Media Type", "unsupported content-type"),
            Self::NotAcceptable => ("Not Acceptable", "no acceptable media type"),
            Self::UriTooLong => ("URI Too Long", "request target exceeds limit"),
            Self::HeadersTooLarge => ("Request Header Fields Too Large", "headers exceed limit"),
            Self::PayloadLimitExceeded => ("Payload Too Large", "payload or response exceeds cap"),
            Self::RateLimited => ("Too Many Requests", "rate limit exceeded"),
            Self::ServiceUnavailable => ("Service Unavailable", "service temporarily unavailable"),
            Self::RequestTimeout => ("Request Timeout", "incomplete request timed out"),
            Self::GatewayTimeout => ("Gateway Timeout", "upstream response timed out"),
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
        (status, title, detail)
    }

    const fn stable_code(&self) -> &'static str {
        if self.status_code() >= 500 {
            return "internal_error";
        }
        match self {
            Self::NotFound => "not_found",
            Self::Forbidden => "forbidden",
            Self::BadRequest(_) => "bad_request",
            Self::UnsupportedMediaType => "unsupported_media_type",
            Self::NotAcceptable => "not_acceptable",
            Self::UriTooLong => "uri_too_long",
            Self::HeadersTooLarge => "headers_too_large",
            Self::PayloadLimitExceeded => "payload_limit_exceeded",
            Self::RateLimited => "rate_limited",
            Self::ServiceUnavailable => "service_unavailable",
            Self::RequestTimeout => "request_timeout",
            Self::GatewayTimeout => "gateway_timeout",
            Self::Gone => "gone",
            Self::PreconditionFailed => "precondition_failed",
            Self::RangeNotSatisfiable => "range_not_satisfiable",
            Self::TlsConfigError => "internal_error",
            Self::Domain(d) => d.code(),
        }
    }

    /// Renders an RFC 9457 `application/problem+json` body without leaking internal backtraces.
    #[must_use]
    pub fn to_problem_json(&self) -> String {
        let (status, title, detail) = self.parts();
        let title = escape_problem_value(title);
        let detail = escape_problem_value(detail);
        format!(r#"{{"type":"about:blank","title":"{title}","status":{status},"detail":"{detail}"}}"#)
    }

    /// Renders a correlated RFC 9457 body including `request_id` and `timestamp_ms`.
    ///
    /// Server failures always use a fixed code and detail, never caller-supplied text.
    #[must_use]
    pub fn to_problem_json_with(&self, context: &ProblemContext) -> String {
        let (status, title, detail) = self.parts();
        let code = self.stable_code();
        let request_id = context.request_id_header();
        let timestamp_ms = context.timestamp_ms();
        let title = escape_problem_value(title);
        let detail = escape_problem_value(detail);
        let code = escape_problem_value(code);
        let request_id = escape_problem_value(&request_id);
        format!(
            r#"{{"type":"about:blank","title":"{title}","status":{status},"detail":"{detail}","code":"{code}","request_id":"{request_id}","timestamp_ms":{timestamp_ms}}}"#
        )
    }
}

impl From<RestError> for DomainError {
    fn from(value: RestError) -> Self {
        match value {
            RestError::NotFound => Self::new(ErrorKind::NotFound, "REST_NOT_FOUND", "route not found"),
            RestError::Forbidden => Self::new(ErrorKind::Forbidden, "REST_FORBIDDEN", "host not allowed"),
            RestError::BadRequest(msg) => Self::new(ErrorKind::InvalidInput, "REST_BAD_REQUEST", msg),
            RestError::UnsupportedMediaType => Self::new(
                ErrorKind::UnsupportedMediaType,
                "REST_UNSUPPORTED_MEDIA_TYPE",
                "unsupported content-type",
            ),
            RestError::NotAcceptable => {
                Self::new(ErrorKind::InvalidInput, "REST_NOT_ACCEPTABLE", "no acceptable media type")
            }
            RestError::UriTooLong => {
                Self::new(ErrorKind::InvalidInput, "REST_URI_TOO_LONG", "request target exceeds limit")
            }
            RestError::HeadersTooLarge => {
                Self::new(ErrorKind::InvalidInput, "REST_HEADERS_TOO_LARGE", "headers exceed limit")
            }
            RestError::PayloadLimitExceeded => Self::new(
                ErrorKind::PayloadTooLarge,
                "REST_PAYLOAD_TOO_LARGE",
                "payload or response exceeds cap",
            ),
            RestError::RateLimited => {
                Self::new(ErrorKind::RateLimited, "REST_RATE_LIMITED", "rate limit exceeded")
            }
            RestError::ServiceUnavailable => Self::new(
                ErrorKind::Unavailable,
                "REST_SERVICE_UNAVAILABLE",
                "service temporarily unavailable",
            ),
            RestError::RequestTimeout => Self::new(
                ErrorKind::RequestTimeout,
                "REST_REQUEST_TIMEOUT",
                "incomplete request timed out",
            ),
            RestError::GatewayTimeout => {
                Self::new(ErrorKind::Timeout, "REST_GATEWAY_TIMEOUT", "upstream response timed out")
            }
            RestError::Gone => Self::new(ErrorKind::NotFound, "REST_GONE", "requested api version is retired"),
            RestError::PreconditionFailed => {
                Self::new(ErrorKind::Conflict, "REST_PRECONDITION_FAILED", "precondition failed")
            }
            RestError::RangeNotSatisfiable => Self::new(
                ErrorKind::InvalidInput,
                "REST_RANGE_NOT_SATISFIABLE",
                "requested range not satisfiable",
            ),
            RestError::TlsConfigError => {
                Self::new(ErrorKind::Internal, "REST_TLS_ERROR", "tls configuration or handshake error")
            }
            RestError::Domain(domain) => domain,
        }
    }
}

/// Private diagnostic trace captured only for server failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiagnosticTrace {
    status: u16,
    code: &'static str,
    redacted: bool,
}

impl DiagnosticTrace {
    /// Captures a trace containing no message, path, symbol, or backtrace text.
    #[must_use]
    pub fn capture(error: &RestError) -> Self {
        Self {
            status: error.status_code(),
            code: error.stable_code(),
            redacted: error.status_code() >= 500,
        }
    }

    /// Returns the captured status code.
    pub const fn status(&self) -> u16 {
        self.status
    }

    /// Returns the stable machine code attached to the trace.
    pub const fn code(&self) -> &'static str {
        self.code
    }

    /// Reports whether the trace is restricted to private logging.
    pub const fn is_redacted(&self) -> bool {
        self.redacted
    }

    /// Renders the log-only trace without any address, path, symbol, or backtrace.
    #[must_use]
    pub fn private_render(&self) -> String {
        format!(
            "status={};code={};redacted={}",
            self.status, self.code, self.redacted
        )
    }

    /// Records one server-failure diagnostic in the operational error counter.
    pub fn emit_private(&self) {
        if self.redacted {
            record_http_error();
        }
    }
}

/// Correlation metadata for one request and every problem it produces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProblemContext {
    correlation: RequestCorrelation,
}

impl ProblemContext {
    /// Derives a deterministic correlation from request identity and clock reading.
    #[must_use]
    pub fn from_request(request: &HttpRequest) -> Self {
        let mut fingerprint = 0xcbf2_9ce4_8422_2325_u64;
        for byte in request
            .method()
            .as_str()
            .bytes()
            .chain(request.path().bytes())
            .chain(request.query().bytes())
        {
            fingerprint ^= u64::from(byte);
            fingerprint = fingerprint.wrapping_mul(0x0100_0000_01b3);
        }
        let headers = u64::try_from(request.headers().len()).unwrap_or(u64::MAX);
        Self {
            correlation: RequestCorrelation::derive(fingerprint ^ headers, request.now_ms),
        }
    }

    /// Builds a correlation from an explicit fingerprint and clock reading.
    #[must_use]
    pub const fn from_seed(seed: u64, now_ms: u64) -> Self {
        Self {
            correlation: RequestCorrelation::derive(seed, now_ms),
        }
    }

    /// Returns the `X-Request-Id` header value.
    #[must_use]
    pub fn request_id_header(&self) -> String {
        format!("{:016x}", self.correlation.request_id())
    }

    /// Returns the correlated clock reading in milliseconds.
    pub const fn timestamp_ms(&self) -> u64 {
        self.correlation.timestamp_ms()
    }

    /// Returns the underlying domain correlation.
    pub const fn correlation(&self) -> RequestCorrelation {
        self.correlation
    }
}

/// Timeout status class selected by a per-route policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum TimeoutStatus {
    /// The client did not complete the request in time (`408`).
    RequestTimeout,
    /// An upstream handler exceeded its budget (`504`).
    #[default]
    GatewayTimeout,
}

impl TimeoutStatus {
    /// Returns the canonical HTTP status code for the class.
    #[must_use]
    pub const fn status_code(self) -> u16 {
        match self {
            Self::RequestTimeout => 408,
            Self::GatewayTimeout => 504,
        }
    }

    /// Builds the REST error representing this timeout class.
    #[must_use]
    pub const fn to_rest_error(self) -> RestError {
        match self {
            Self::RequestTimeout => RestError::RequestTimeout,
            Self::GatewayTimeout => RestError::GatewayTimeout,
        }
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

#[cfg(test)]
#[path = "error_tests.rs"]
mod tests;
