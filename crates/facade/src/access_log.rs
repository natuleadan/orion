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

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use orion_contracts::{AccessLogMode, DomainError, LogSink};

use crate::http_dispatch::error_body;
use crate::http_server::{HttpRequest, write_response};

/// Runtime access-log configuration shared across connections.
#[derive(Clone)]
pub(crate) struct AccessLogRuntime {
    sink: Arc<dyn LogSink>,
    mode: AccessLogMode,
    sample_permille: u32,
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

impl AccessLogRuntime {
    /// Creates a runtime emitting according to `mode`, keeping at
    /// most `sample_permille` of every thousand eligible responses
    /// (values above 1000 behave as 1000).
    pub(crate) fn new(sink: Arc<dyn LogSink>, mode: AccessLogMode, sample_permille: u32) -> Self {
        Self { sink, mode, sample_permille: sample_permille.min(1_000), counter: Arc::new(AtomicU64::new(0)) }
    }

    /// Emits one access-log line if policy and sampling admit it.
    pub(crate) fn maybe_emit(
        &self,
        method: &str,
        path: &str,
        status: u16,
        duration_ms: u64,
        request_id: &str,
        trace_id: &str,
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
        let status_text = status.to_string();
        let duration_text = duration_ms.to_string();
        let line = orion_security::format_structured_log(&[
            ("method", method),
            ("path", path),
            ("status", &status_text),
            ("duration_ms", &duration_text),
            ("request_id", request_id),
            ("trace_id", trace_id),
        ]);
        self.sink.emit(&line);
    }

    /// Emits through [`Self::maybe_emit`] with captured fields, or with
    /// empty fields when no request head could be captured.
    pub(crate) fn emit_captured(&self, capture: Option<&LogCapture>, status: u16, duration_ms: u64) {
        match capture {
            Some(captured) => {
                self.maybe_emit(&captured.method, &captured.path, status, duration_ms, &captured.request_id, &captured.trace_id);
            }
            None => self.maybe_emit("", "", status, duration_ms, "", ""),
        }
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
}

/// Renders a W3C `traceparent` header as its 32-digit hex trace ID.
pub(crate) fn trace_id_hex(header: Option<&str>) -> String {
    let Some(context) = header.and_then(orion_contracts::TraceContext::parse_traceparent) else {
        return String::new();
    };
    let mut rendered = String::with_capacity(32);
    for byte in context.trace_id {
        for nibble in [byte >> 4, byte & 0x0f] {
            rendered.push(char::from_digit(u32::from(nibble), 16).unwrap_or('0'));
        }
    }
    rendered
}

/// Captures the log fields of `request` before any sanitization runs.
pub(crate) fn capture_log_fields(request: &HttpRequest) -> LogCapture {
    LogCapture {
        method: request.method.clone(),
        path: request.path.clone(),
        request_id: request
            .headers
            .get("x-request-id")
            .map(|value| value.split_whitespace().next().unwrap_or_default().to_owned())
            .unwrap_or_default(),
        trace_id: trace_id_hex(request.headers.get("traceparent").map(String::as_str)),
    }
}

/// Milliseconds elapsed since `started`, saturating at the type bound.
pub(crate) fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Records one pre-dispatch rejection in the shared RED counters.
pub(crate) fn record_rejected(status: u16, duration_ms: u64) {
    let _ = orion_contracts::record_red(status, duration_ms);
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
    let duration_ms = elapsed_ms(started);
    record_rejected(status, duration_ms);
    if let Some(runtime) = runtime {
        runtime.emit_captured(capture, status, duration_ms);
    }
    let body = error_body(err);
    let _ = write_response(
        stream,
        status,
        &body,
        &BTreeMap::from([(String::from("content-type"), String::from("application/problem+json"))]),
    )
    .await;
}

#[cfg(test)]
mod tests {
    use super::AccessLogRuntime;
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

    fn runtime(mode: AccessLogMode, permille: u32) -> (AccessLogRuntime, Arc<Mutex<Vec<String>>>) {
        let sink = VecSink::default();
        let lines = Arc::clone(&sink.lines);
        (AccessLogRuntime::new(Arc::new(sink), mode, permille), lines)
    }

    #[test]
    fn skip_2xx_suppresses_successes_and_emits_errors_with_fields() {
        let (runtime, lines) = runtime(AccessLogMode::Skip2xx, 1_000);
        runtime.maybe_emit("GET", "/ok", 200, 3, "req-1", "");
        runtime.maybe_emit("GET", "/users/a@example.com", 404, 7, "req-2", "4bf92f3577b34da6a03ce929d0e0e4736");
        let lines = lines.lock().expect("lines lock");
        assert_eq!(lines.len(), 1, "only the error response is logged: {lines:?}");
        let line = &lines[0];
        assert!(line.contains("method=GET"), "{line}");
        assert!(line.contains("status=404"), "{line}");
        assert!(line.contains("duration_ms=7"), "{line}");
        assert!(line.contains("request_id=req-2"), "{line}");
        assert!(line.contains("trace_id=4bf92f3577b34da6a03ce929d0e0e4736"), "{line}");
        assert!(!line.contains("a@example.com"), "path PII is redacted: {line}");
        assert!(line.contains("[REDACTED]"), "redaction token present: {line}");
    }

    #[test]
    fn sampling_zero_never_emits_and_full_always_emits() {
        let (never, lines) = runtime(AccessLogMode::All, 0);
        for _ in 0..20 {
            never.maybe_emit("GET", "/x", 500, 1, "r", "");
        }
        assert!(lines.lock().expect("lines lock").is_empty());

        let (always, lines) = runtime(AccessLogMode::All, 1_000);
        for _ in 0..20 {
            always.maybe_emit("GET", "/x", 500, 1, "r", "");
        }
        assert_eq!(lines.lock().expect("lines lock").len(), 20);
    }

    #[test]
    fn sampling_half_permille_spreads_deterministically() {
        let (half, lines) = runtime(AccessLogMode::All, 500);
        for _ in 0..1_000 {
            half.maybe_emit("GET", "/x", 500, 1, "r", "");
        }
        let emitted = lines.lock().expect("lines lock").len();
        assert_eq!(emitted, 500, "modular sampling emits exactly permille per thousand");

        let (one, lines) = runtime(AccessLogMode::All, 1);
        for _ in 0..1_000 {
            one.maybe_emit("GET", "/x", 500, 1, "r", "");
        }
        assert_eq!(lines.lock().expect("lines lock").len(), 1, "1 permille emits exactly once per thousand");
    }

    #[test]
    fn sample_permille_above_1000_clamps_to_full() {
        let (runtime, lines) = runtime(AccessLogMode::All, 5_000);
        runtime.maybe_emit("GET", "/x", 200, 1, "r", "");
        assert_eq!(lines.lock().expect("lines lock").len(), 1);
    }
}
