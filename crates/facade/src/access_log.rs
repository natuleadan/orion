//! Access-log emission for dispatched and rejected requests.
//!
//! The runtime decides per response whether a line is emitted
//! (status policy plus deterministic sampling) and formats it
//! through the security crate's redacting formatter before handing
//! it to the consumer's [`LogSink`]. It runs for dispatched
//! responses in the normal connection path, including protocol
//! upgrade responses, and for connection-level rejections before
//! dispatch (admission, read failure or timeout, inbound
//! sanitization): those carry whatever fields could be captured
//! before the rejection, with empty fields where no request head
//! was parsed yet.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use orion_contracts::{AccessLogMode, DomainError, LogSink};
use orion_security::log::LogValue;

use crate::http_server::{HttpRequest, TransportSecurity, write_response_with_security};

/// Controls whether the authenticated subject is emitted in access-log lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum AccessLogSubjectMode {
    /// Omit `subject` from access-log lines (default, PII-safe).
    #[default]
    Omit,
    /// Include `subject` when available on the captured request.
    Include,
}

/// Log severity emitted for `3xx` redirect responses in access logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum RedirectLogLevel {
    /// Emit `info` (default).
    #[default]
    Info,
    /// Emit `debug`.
    Debug,
    /// Emit `warn`.
    Warn,
    /// Emit `error`.
    Error,
}

impl RedirectLogLevel {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }
}

/// Runtime access-log configuration shared across connections.
#[derive(Clone)]
pub(crate) struct AccessLogRuntime {
    sink: Arc<dyn LogSink>,
    mode: AccessLogMode,
    sample_permille: u32,
    subject_mode: AccessLogSubjectMode,
    redirect_level: RedirectLogLevel,
    slow_threshold_ms: Option<u64>,
    sse_slow_threshold_ms: Option<u64>,
    counter: Arc<AtomicU64>,
}

impl fmt::Debug for AccessLogRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccessLogRuntime")
            .field("mode", &self.mode)
            .field("sample_permille", &self.sample_permille)
            .finish_non_exhaustive()
    }
}

/// Maps a terminal status onto its access-log level name.
fn level_for_status(status: u16, redirect_level: RedirectLogLevel) -> &'static str {
    match status {
        200..=299 => "info",
        300..=399 => redirect_level.as_str(),
        400..=499 => "warn",
        _ => "error",
    }
}

impl AccessLogRuntime {
    /// Creates a runtime emitting according to `mode`, keeping at
    /// most `sample_permille` of every thousand eligible responses
    /// (values above 1000 behave as 1000).
    pub(crate) fn new(sink: Arc<dyn LogSink>, mode: AccessLogMode, sample_permille: u32) -> Self {
        Self { sink, mode, sample_permille: sample_permille.min(1_000), subject_mode: AccessLogSubjectMode::Omit, redirect_level: RedirectLogLevel::Info, slow_threshold_ms: None, sse_slow_threshold_ms: None, counter: Arc::new(AtomicU64::new(0)) }
    }

    /// Configures whether the authenticated subject is included in access logs.
    pub(crate) const fn with_subject_mode(mut self, subject_mode: AccessLogSubjectMode) -> Self {
        self.subject_mode = subject_mode;
        self
    }

    /// Configures the access-log severity emitted for `3xx` responses.
    pub(crate) const fn with_redirect_level(mut self, redirect_level: RedirectLogLevel) -> Self {
        self.redirect_level = redirect_level;
        self
    }

    /// Configures slow-call thresholds (normal and SSE, in
    /// milliseconds). At or above the applicable threshold the line
    /// escalates from info to warn and carries `slow=true`. Mode and
    /// sampling still apply first: suppressed lines are never marked.
    /// SSE requests use the SSE threshold when set, falling back to
    /// the normal one.
    pub(crate) const fn with_slow_thresholds(
        mut self,
        normal_ms: Option<u64>,
        sse_ms: Option<u64>,
    ) -> Self {
        self.slow_threshold_ms = normal_ms;
        self.sse_slow_threshold_ms = sse_ms;
        self
    }

    /// Returns `true` when access-log lines should include the authenticated subject.
    pub(crate) const fn includes_subject(&self) -> bool {
        matches!(self.subject_mode, AccessLogSubjectMode::Include)
    }

    /// Emits one access-log line if policy and sampling admit it.
    pub(crate) fn maybe_emit(
        &self,
        captured: &LogCapture,
        status: u16,
        duration_ms: u64,
        response_body_bytes: u64,
        error_code: Option<&str>,
    ) {
        if !self.mode.should_log(status) || self.sample_permille == 0 {
            return;
        }
        if self.sample_permille < 1_000 {
            let sequence = self.counter.fetch_add(1, Ordering::Relaxed);
            let spread = (u128::from(sequence) * u128::from(self.sample_permille)) % 1_000;
            if spread >= u128::from(self.sample_permille) {
                return;
            }
        }
        let slow_threshold = if captured.is_sse {
            self.sse_slow_threshold_ms.or(self.slow_threshold_ms)
        } else {
            self.slow_threshold_ms
        };
        let slow = slow_threshold.is_some_and(|threshold| duration_ms >= threshold);
        let base_level = level_for_status(status, self.redirect_level);
        let level = if slow && base_level == "info" { "warn" } else { base_level };
        let mut fields = vec![
            ("timestamp_ms", LogValue::Number(unix_ms_now())),
            ("method", LogValue::Text(captured.method.clone())),
            ("path", LogValue::Text(captured.path.clone())),
            ("status", LogValue::Number(i64::from(status))),
            ("level", LogValue::Text(String::from(level))),
            ("duration_ms", LogValue::Number(i64::try_from(duration_ms).unwrap_or(i64::MAX))),
            ("request_body_bytes", LogValue::Number(i64::try_from(captured.request_body_bytes).unwrap_or(i64::MAX))),
            ("response_body_bytes", LogValue::Number(i64::try_from(response_body_bytes).unwrap_or(i64::MAX))),
            ("request_id", LogValue::Text(captured.request_id.clone())),
            ("trace_id", LogValue::Text(captured.trace_id.clone())),
            ("span_id", LogValue::Text(captured.span_id.clone())),
            ("error_code", LogValue::Text(String::from(error_code.unwrap_or("")))),
        ];
        if slow {
            fields.push(("slow", LogValue::Bool(true)));
        }
        if matches!(self.subject_mode, AccessLogSubjectMode::Include) {
            fields.push((
                "subject",
                LogValue::Text(captured.subject.clone().unwrap_or_default()),
            ));
        }
        let line = orion_security::log::format_typed_log(&fields);
        self.sink.emit(&line);
    }

    /// Flushes the wrapped sink (called once at application shutdown).
    pub(crate) fn flush_sink(&self) {
        self.sink.flush();
    }

    /// Closes the wrapped sink (called once at application shutdown).
    pub(crate) fn close_sink(&self) {
        self.sink.close();
    }

    /// Emits through [`Self::maybe_emit`] with captured fields, or with
    /// empty fields when no request head could be captured.
    pub(crate) fn emit_captured(
        &self,
        capture: Option<&LogCapture>,
        status: u16,
        duration_ms: u64,
        response_body_bytes: u64,
        error_code: Option<&str>,
    ) {
        if let Some(captured) = capture {
            self.maybe_emit(captured, status, duration_ms, response_body_bytes, error_code);
            return;
        }
        let empty = LogCapture {
            method: String::new(),
            path: String::new(),
            request_id: String::new(),
            trace_id: String::new(),
            span_id: String::new(),
            request_body_bytes: 0,
            subject: None,
            is_sse: false,
        };
        self.maybe_emit(&empty, status, duration_ms, response_body_bytes, error_code);
    }
}

/// Request fields captured for one access-log line.
///
/// Captured before inbound sanitization so pre-dispatch rejections can
/// be logged with the same shape as dispatched responses; values still
/// pass through the redacting formatter in [`AccessLogRuntime::maybe_emit`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LogCapture {
    /// Upper-case HTTP method token.
    pub(crate) method: String,
    /// Raw request path.
    pub(crate) path: String,
    /// First request-id token, if the header was present.
    pub(crate) request_id: String,
    /// Hex trace identifier from a valid `traceparent`, if present.
    pub(crate) trace_id: String,
    /// Hex server-span identifier when a span was captured, else empty.
    pub(crate) span_id: String,
    /// Request body size in bytes as read from the wire.
    pub(crate) request_body_bytes: u64,
    /// Optional authenticated subject attached when opt-in logging is enabled.
    pub(crate) subject: Option<String>,
    /// Whether the request asked for a server-sent event stream.
    pub(crate) is_sse: bool,
}

/// Renders bytes as lowercase hex.
pub(crate) fn hex_bytes(bytes: &[u8]) -> String {
    let mut rendered = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        for nibble in [byte >> 4, byte & 0x0f] {
            rendered.push(char::from_digit(u32::from(nibble), 16).unwrap_or('0'));
        }
    }
    rendered
}

/// Renders a W3C `traceparent` header as its 32-digit hex trace ID.
pub(crate) fn trace_id_hex(header: Option<&str>) -> String {
    let Some(context) = header.and_then(orion_contracts::TraceContext::parse_traceparent) else {
        return String::new();
    };
    hex_bytes(&context.trace_id)
}

/// Captures the log fields of `request` before any sanitization runs.
pub(crate) fn capture_log_fields(request: &HttpRequest) -> LogCapture {
    LogCapture {
        method: request.method.clone(),
        path: orion_security::log::redact_query_secrets(&request.path),
        request_id: request
            .headers
            .get("x-request-id")
            .map(|value| value.split_whitespace().next().unwrap_or_default().to_owned())
            .unwrap_or_default(),
        trace_id: trace_id_hex(request.headers.get("traceparent").map(String::as_str)),
        span_id: String::new(),
        request_body_bytes: u64::try_from(request.body.len()).unwrap_or(u64::MAX),
        subject: None,
        is_sse: request
            .headers
            .get("accept")
            .is_some_and(|value| value.to_ascii_lowercase().contains("text/event-stream")),
    }
}

/// Milliseconds elapsed since `started`, saturating at the type bound.
pub(crate) fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Microseconds elapsed since `started`, saturating at the type bound.
pub(crate) fn elapsed_us(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX)
}

fn unix_ms_now() -> i64 {
    i64::try_from(unix_ms_u64()).unwrap_or(i64::MAX)
}

pub(crate) fn unix_ms_u64() -> u64 {
    u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |duration| duration.as_millis()),
    )
    .unwrap_or(u64::MAX)
}

/// Records one HTTP outcome in RED microsecond counters and unified error total.
pub(crate) fn record_http_outcome(status: u16, started: Instant) {
    let _ = orion_contracts::record_red_micros(status, elapsed_us(started));
    if status >= 400 {
        let _ = orion_contracts::record_http_error();
    }
}

/// Writes a pre-dispatch rejection response, then records it.
///
/// The wire status is `status` (callers pass the exact code they used to
/// write before this helper existed); the problem body keeps the shape
/// of `err`. Access-log policy and sampling still decide emission.
pub(crate) async fn reject_observed<S>(
    stream: &mut S,
    runtime: Option<&AccessLogRuntime>,
    capture: Option<&LogCapture>,
    started: Instant,
    status: u16,
    err: &DomainError,
) where
    S: tokio::io::AsyncWrite + Unpin,
{
    reject_observed_with_security(
        stream,
        runtime,
        capture,
        started,
        status,
        err,
        TransportSecurity::Plain,
    )
    .await;
}

/// Writes a pre-dispatch rejection with explicit [`TransportSecurity`], then records it.
pub(crate) async fn reject_observed_with_security<S>(
    stream: &mut S,
    runtime: Option<&AccessLogRuntime>,
    capture: Option<&LogCapture>,
    started: Instant,
    status: u16,
    err: &DomainError,
    security: TransportSecurity,
) where
    S: tokio::io::AsyncWrite + Unpin,
{
    let duration_ms = elapsed_ms(started);
    record_http_outcome(status, started);
    let ts = unix_ms_u64();
    let request_id = capture
        .map(|cap| cap.request_id.as_str())
        .filter(|id| !id.is_empty())
        .map_or_else(|| format!("req-{ts:016x}"), str::to_owned);
    let body = crate::http_dispatch::error_body_correlated(err, &request_id, ts);
    if let Some(runtime) = runtime {
        let response_body_bytes = u64::try_from(body.len()).unwrap_or(u64::MAX);
        runtime.emit_captured(capture, status, duration_ms, response_body_bytes, Some(err.code()));
    }
    let mut headers = crate::http_dispatch::correlation_headers(&request_id, ts);
    headers.insert(String::from("content-type"), String::from("application/problem+json"));
    let _ = write_response_with_security(stream, status, &body, &headers, security).await;
}

#[cfg(test)]
mod tests {
    use super::{AccessLogRuntime, LogCapture};
    use orion_contracts::{AccessLogMode, LogSink};
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct VecSink {
        lines: Arc<Mutex<Vec<String>>>,
    }

    impl LogSink for VecSink {
        fn emit(&self, line: &str) {
            self.lines.lock().expect("sink lock").push(String::from(line));
        }
    }

    fn captured(method: &str, path: &str, request_id: &str, trace_id: &str, span_id: &str) -> LogCapture {
        LogCapture {
            method: String::from(method),
            path: String::from(path),
            request_id: String::from(request_id),
            trace_id: String::from(trace_id),
            span_id: String::from(span_id),
            request_body_bytes: 0,
            subject: None,
            is_sse: false,
        }
    }

    fn runtime(mode: AccessLogMode, permille: u32) -> (AccessLogRuntime, Arc<Mutex<Vec<String>>>) {
        let sink = VecSink::default();
        let lines = Arc::clone(&sink.lines);
        (AccessLogRuntime::new(Arc::new(sink), mode, permille), lines)
    }

    #[test]
    fn skip_2xx_suppresses_successes_and_emits_errors_with_fields() {
        let (runtime, lines) = runtime(AccessLogMode::Skip2xx, 1_000);
        runtime.maybe_emit(&captured("GET", "/ok", "req-1", "", ""), 200, 3, 0, None);
        runtime.maybe_emit(&captured("GET", "/users/a@example.com", "req-2", "4bf92f3577b34da6a03ce929d0e0e4736", "00f067aa0ba902b7"), 404, 7, 0, Some("SCHEMA_REJECTED"));
        let lines = lines.lock().expect("lines lock");
        assert_eq!(lines.len(), 1, "only the error response is logged: {lines:?}");
        let line = &lines[0];
        assert!(line.contains("method=GET"), "{line}");
        assert!(line.contains("status=404"), "{line}");
        assert!(line.contains("duration_ms=7"), "{line}");
        assert!(line.contains("request_id=req-2"), "{line}");
        assert!(line.contains("trace_id=4bf92f3577b34da6a03ce929d0e0e4736"), "{line}");
        assert!(line.contains("span_id=00f067aa0ba902b7"), "{line}");
        assert!(line.contains("level=warn"), "404 maps to warn: {line}");
        assert!(line.contains("request_body_bytes=0"), "request size rendered: {line}");
        assert!(line.contains("response_body_bytes=0"), "response size rendered: {line}");
        assert!(line.contains("error_code=SCHEMA_REJECTED"), "error code rendered: {line}");
        assert!(!line.contains("a@example.com"), "path PII is redacted: {line}");
        assert!(line.contains("[REDACTED]"), "redaction token present: {line}");
    }

    #[test]
    fn sampling_zero_never_emits_and_full_always_emits() {
        let (never, lines) = runtime(AccessLogMode::All, 0);
        for _ in 0..20 {
            never.maybe_emit(&captured("GET", "/x", "r", "", ""), 500, 1, 0, None);
        }
        assert!(lines.lock().expect("lines lock").is_empty());

        let (always, lines) = runtime(AccessLogMode::All, 1_000);
        for _ in 0..20 {
            always.maybe_emit(&captured("GET", "/x", "r", "", ""), 500, 1, 0, None);
        }
        assert_eq!(lines.lock().expect("lines lock").len(), 20);
    }

    #[test]
    fn sampling_half_permille_spreads_deterministically() {
        let (half, lines) = runtime(AccessLogMode::All, 500);
        for _ in 0..1_000 {
            half.maybe_emit(&captured("GET", "/x", "r", "", ""), 500, 1, 0, None);
        }
        let emitted = lines.lock().expect("lines lock").len();
        assert_eq!(emitted, 500, "modular sampling emits exactly permille per thousand");

        let (one, lines) = runtime(AccessLogMode::All, 1);
        for _ in 0..1_000 {
            one.maybe_emit(&captured("GET", "/x", "r", "", ""), 500, 1, 0, None);
        }
        assert_eq!(lines.lock().expect("lines lock").len(), 1, "1 permille emits exactly once per thousand");
    }

    #[test]
    fn sample_permille_above_1000_clamps_to_full() {
        let (runtime, lines) = runtime(AccessLogMode::All, 5_000);
        runtime.maybe_emit(&captured("GET", "/x", "r", "", ""), 200, 1, 0, None);
        assert_eq!(lines.lock().expect("lines lock").len(), 1);
    }
}

#[cfg(test)]
mod redirect_level_tests {
    use std::sync::{Arc, Mutex};
    use orion_contracts::{AccessLogMode, LogSink};
    use super::{LogCapture, RedirectLogLevel};

    struct Collect(Arc<Mutex<Vec<String>>>);
    impl LogSink for Collect {
        fn emit(&self, line: &str) { self.0.lock().expect("log lock").push(line.to_owned()); }
    }

    fn capture() -> LogCapture {
        LogCapture { method: String::from("GET"), path: String::from("/old"), request_id: String::from("r1"), trace_id: String::new(), span_id: String::new(), request_body_bytes: 0, subject: None, is_sse: false }
    }

    #[test]
    fn builder_redirect_level_is_order_independent() {
        let (lines_a, lines_b) = (Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(Vec::new())));
        let builder_a = crate::builder::AppBuilder::new().with_access_log(Arc::new(Collect(Arc::clone(&lines_a))), AccessLogMode::All).with_access_log_redirect_level(RedirectLogLevel::Debug);
        let builder_b = crate::builder::AppBuilder::new().with_access_log_redirect_level(RedirectLogLevel::Debug).with_access_log(Arc::new(Collect(Arc::clone(&lines_b))), AccessLogMode::All);
        builder_a.access_log.expect("rt a").maybe_emit(&capture(), 301, 1, 0, None);
        builder_b.access_log.expect("rt b").maybe_emit(&capture(), 301, 1, 0, None);
        assert!(lines_a.lock().expect("a")[0].contains("level=debug ") && lines_b.lock().expect("b")[0].contains("level=debug "));
    }
}
