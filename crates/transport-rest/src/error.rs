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

/// Escapes a value for interpolation inside a JSON string literal.
fn escape_problem_value(value: &str) -> String {
 use core::fmt::Write as _;
 let mut escaped = String::with_capacity(value.len());
 for character in value.chars() {
  match character {
   '"' => escaped.push_str("\\\""),
   '\\' => escaped.push_str("\\\\"),
   '\n' => escaped.push_str("\\n"),
   '\r' => escaped.push_str("\\r"),
   '\t' => escaped.push_str("\\t"),
   c if c.is_control() => { let _ = write!(escaped, "\\u{:04x}", u32::from(c)); }
   c => escaped.push(c),
  }
 }
 escaped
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
mod tests {
    use orion_contracts::{DomainError, ErrorKind};

    use super::{DiagnosticTrace, ProblemContext, RestError, TimeoutStatus};
    use crate::http_types::HttpRequest;
    use crate::method::HttpMethod;
    use crate::pipeline::{CachePolicy, HttpPipeline, PipelinePolicy, RedirectPolicy};

    #[test]
    fn route_timeout_status_maps_to_distinct_problem_codes() {
        let request = TimeoutStatus::RequestTimeout;
        let gateway = TimeoutStatus::GatewayTimeout;
        assert_eq!(request.status_code(), 408);
        assert_eq!(gateway.status_code(), 504);
        assert_eq!(request.to_rest_error().status_code(), 408);
        assert_eq!(gateway.to_rest_error().status_code(), 504);
        let body = request.to_rest_error().to_problem_json();
        assert!(body.contains("\"status\":408"), "body {body}");
        assert!(body.contains("Request Timeout"), "body {body}");
        let body = gateway.to_rest_error().to_problem_json();
        assert!(body.contains("\"status\":504"), "body {body}");
        assert!(body.contains("Gateway Timeout"), "body {body}");
        assert_eq!(TimeoutStatus::default(), gateway);
        assert_eq!(RestError::GatewayTimeout.status_code(), 504);
    }

    #[test]
    fn server_failure_keeps_private_trace_out_of_serialization() {
        let hostile = "/home/bad/src/orion::handler backtrace at 0xdeadbeef";
        let error = RestError::Domain(DomainError::with_owned_message(
            ErrorKind::Internal,
            "LEAK_CODE",
            hostile,
        ));
        let plain = error.to_problem_json();
        let context = ProblemContext::from_seed(9, 11);
        let correlated = error.to_problem_json_with(&context);
        let trace = DiagnosticTrace::capture(&error);
        let private = trace.private_render();
        for rendered in [&plain, &correlated, &private] {
            for leaked in ["backtrace", "/home/bad", "orion::", "0xdeadbeef", "LEAK_CODE"] {
                assert!(!rendered.contains(leaked), "leaked {leaked} in {rendered}");
            }
        }
        assert!(trace.is_redacted());
        assert_eq!(trace.status(), 500);
        assert_eq!(trace.code(), "internal_error");
    }

    #[test]
    fn problem_json_escapes_hostile_detail() {
        let error = RestError::Domain(DomainError::with_owned_message(
            ErrorKind::InvalidInput,
            "BAD_INPUT",
            "bad \"quote\" \\ slash\nnewline",
        ));
        let body = error.to_problem_json_with(&ProblemContext::from_seed(3, 5));
        assert!(body.contains("\\\"quote\\\""), "quote escaped: {body}");
        assert!(body.contains("\\\\ slash"), "backslash escaped: {body}");
        assert!(body.contains("\\nnewline"), "newline escaped: {body}");
        assert!(!body.contains('\n'), "no raw newline in json: {body}");
    }

    #[test]
    fn early_rejection_emits_correlated_request_id_and_timestamp() {
        let mut pipeline = HttpPipeline::new(
            PipelinePolicy::new().with_posture(RedirectPolicy::None, CachePolicy::Public),
        );
        let request = HttpRequest::new(HttpMethod::Get, "/early", "", &[], b"", 4_321);
        let response = pipeline.handle(&request);
        assert_eq!(response.status(), 400, "missing Host rejects before routing");
        let header = response.header("x-request-id").expect("request id header");
        assert_eq!(
            ProblemContext::from_request(&request).request_id_header(),
            header,
            "header correlates with the request fingerprint"
        );
        assert_eq!(response.header("x-request-timestamp"), Some("4321"));
        let body = String::from_utf8_lossy(response.body());
        assert!(body.contains(&format!("\"request_id\":\"{header}\"")));
        assert!(body.contains("\"timestamp_ms\":4321"), "body {body}");
        assert_eq!(
            ProblemContext::from_request(&request),
            ProblemContext::from_request(&request),
            "correlation is deterministic"
        );
    }
}
