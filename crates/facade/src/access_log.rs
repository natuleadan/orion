//! Access-log emission for dispatched requests.
//!
//! The runtime decides per response whether a line is emitted
//! (status policy plus deterministic sampling) and formats it
//! through the security crate's redacting formatter before handing
//! it to the consumer's [`LogSink`]. It runs for dispatched
//! responses in the normal connection path, including protocol
//! upgrade responses. Duration measures dispatch plus response
//! write, starting after the request has been read and sanitized;
//! connection-level rejections before dispatch (admission, read
//! timeout, inbound sanitization) are not emitted in this version.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use orion_contracts::{AccessLogMode, LogSink};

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
        ]);
        self.sink.emit(&line);
    }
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
        runtime.maybe_emit("GET", "/ok", 200, 3, "req-1");
        runtime.maybe_emit("GET", "/users/a@example.com", 404, 7, "req-2");
        let lines = lines.lock().expect("lines lock");
        assert_eq!(lines.len(), 1, "only the error response is logged: {lines:?}");
        let line = &lines[0];
        assert!(line.contains("method=GET"), "{line}");
        assert!(line.contains("status=404"), "{line}");
        assert!(line.contains("duration_ms=7"), "{line}");
        assert!(line.contains("request_id=req-2"), "{line}");
        assert!(!line.contains("a@example.com"), "path PII is redacted: {line}");
        assert!(line.contains("[REDACTED]"), "redaction token present: {line}");
    }

    #[test]
    fn sampling_zero_never_emits_and_full_always_emits() {
        let (never, lines) = runtime(AccessLogMode::All, 0);
        for _ in 0..20 {
            never.maybe_emit("GET", "/x", 500, 1, "r");
        }
        assert!(lines.lock().expect("lines lock").is_empty());

        let (always, lines) = runtime(AccessLogMode::All, 1_000);
        for _ in 0..20 {
            always.maybe_emit("GET", "/x", 500, 1, "r");
        }
        assert_eq!(lines.lock().expect("lines lock").len(), 20);
    }

    #[test]
    fn sampling_half_permille_spreads_deterministically() {
        let (half, lines) = runtime(AccessLogMode::All, 500);
        for _ in 0..1_000 {
            half.maybe_emit("GET", "/x", 500, 1, "r");
        }
        let emitted = lines.lock().expect("lines lock").len();
        assert_eq!(emitted, 500, "modular sampling emits exactly permille per thousand");

        let (one, lines) = runtime(AccessLogMode::All, 1);
        for _ in 0..1_000 {
            one.maybe_emit("GET", "/x", 500, 1, "r");
        }
        assert_eq!(lines.lock().expect("lines lock").len(), 1, "1 permille emits exactly once per thousand");
    }

    #[test]
    fn sample_permille_above_1000_clamps_to_full() {
        let (runtime, lines) = runtime(AccessLogMode::All, 5_000);
        runtime.maybe_emit("GET", "/x", 200, 1, "r");
        assert_eq!(lines.lock().expect("lines lock").len(), 1);
    }
}
