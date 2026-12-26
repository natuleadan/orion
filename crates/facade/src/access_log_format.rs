//! Access-log line formats: the default key=value rendering and an
//! opt-in single-line JSON preset with identical field order, redaction,
//! and escaping (via `format_typed_log_json`).

use orion_security::LogValue;

use super::{AccessLogCompletionHook, AccessLogExcluder, LogCapture};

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

/// One custom access-log tag: a name plus a provider evaluated over the
    /// captured request fields at emission time.
pub type AccessLogExtraFieldProvider =
    std::sync::Arc<dyn Fn(&super::LogCapture) -> String + Send + Sync>;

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
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }
}


/// Wire format for access-log lines.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum AccessLogFormat {
    /// Space-separated `key=value` pairs (default, unchanged).
    #[default]
    KeyValue,
    /// Single-line JSON object with the same fields in the same order.
    Json,
    /// Caller template with `${field}` placeholders over the standard
    /// fields plus custom tags.
    Template(String),
}

/// Inputs for [`render_json_line`].
#[derive(Debug, Clone, Copy)]
pub(super) struct AccessLogLine<'a> {
    /// Captured request fields.
    pub(super) captured: &'a LogCapture,
    /// Terminal response status.
    pub(super) status: u16,
    /// Severity label for the status class.
    pub(super) level: &'a str,
    /// Dispatch duration in milliseconds.
    pub(super) duration_ms: u64,
    /// Response body size in bytes.
    pub(super) response_body_bytes: u64,
    /// Stable error code, when the outcome was an error.
    pub(super) error_code: Option<&'a str>,
    /// Whether the slow threshold was crossed.
    pub(super) slow: bool,
    /// Whether the subject field is included.
    pub(super) include_subject: bool,
}

/// Renders one access-log line as JSON, mirroring the key=value field
/// order exactly (`slow` only when slow, `subject` only when included).
fn log_fields(line: &AccessLogLine<'_>) -> Vec<(&'static str, LogValue)> {
    let number = |value: u64| LogValue::Number(i64::try_from(value).unwrap_or(i64::MAX));
    let mut fields: Vec<(&str, LogValue)> = vec![
        ("timestamp_ms", LogValue::Number(super::unix_ms_now())),
        ("method", LogValue::Text(line.captured.method.clone())),
        ("path", LogValue::Text(line.captured.path.clone())),
        ("status", LogValue::Number(i64::from(line.status))),
        ("level", LogValue::Text(String::from(line.level))),
        ("duration_ms", number(line.duration_ms)),
        ("request_body_bytes", number(line.captured.request_body_bytes)),
        ("response_body_bytes", number(line.response_body_bytes)),
        ("request_id", LogValue::Text(line.captured.request_id.clone())),
        ("trace_id", LogValue::Text(line.captured.trace_id.clone())),
        ("span_id", LogValue::Text(line.captured.span_id.clone())),
        ("error_code", LogValue::Text(String::from(line.error_code.unwrap_or("")))),
    ];
    if line.slow {
        fields.push(("slow", LogValue::Bool(true)));
    }
    if line.include_subject {
        fields.push((
            "subject",
            LogValue::Text(String::from(line.captured.subject.as_deref().unwrap_or(""))),
        ));
    }
    fields
}

/// Renders one access-log line as JSON, mirroring the key=value field
/// order exactly (`slow` only when slow, `subject` only when included).
pub(super) fn render_json_line(line: AccessLogLine<'_>) -> String {
    orion_security::format_typed_log_json(&log_fields(&line))
}

/// Renders one access-log line through a caller `pattern` with
/// `${field}` placeholders over the standard fields plus `extra_fields`
/// (evaluated over the captured request). Unknown placeholders render
/// empty; sensitive standard fields are masked.
pub(super) fn render_template_line(
    pattern: &str,
    line: &AccessLogLine<'_>,
    extra_fields: &[(String, AccessLogExtraFieldProvider)],
) -> String {
    use std::collections::BTreeMap;
    let mut values: BTreeMap<String, String> = BTreeMap::new();
    for (name, value) in log_fields(line) {
        let rendered = if orion_security::log::is_sensitive_log_name(name) {
            String::from("***")
        } else {
            match value {
                LogValue::Text(text) => orion_security::log::redact_pii(&text),
                LogValue::Number(number) => number.to_string(),
                LogValue::Bool(flag) => String::from(if flag { "true" } else { "false" }),
                LogValue::Redacted => String::from("***"),
                _ => String::new(),
            }
        };
        values.insert(String::from(name), rendered);
    }
    for (name, provider) in extra_fields {
        if values.contains_key(name) {
            continue;
        }
        let placeholder = format!("${{{name}}}");
        let spaced = format!("${{ {name} }}");
        if !pattern.contains(&placeholder) && !pattern.contains(&spaced) {
            continue;
        }
        let rendered = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| provider(line.captured))).unwrap_or_default();
        values.insert(name.clone(), rendered);
    }
    let mut out = String::with_capacity(pattern.len() + 64);
    let mut rest = pattern;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let tail = &rest[start + 2..];
        if let Some(end) = tail.find('}') {
            out.push_str(values.get(tail[..end].trim()).map_or("", String::as_str));
            rest = &tail[end + 1..];
        } else {
            out.push_str("${");
            rest = tail;
        }
    }
    out.push_str(rest);
    out
}

impl super::AccessLogRuntime {
    /// Adds one custom tag provider evaluated over captured fields.
    pub(crate) fn with_custom_tag(mut self, name: impl Into<String>, provider: AccessLogExtraFieldProvider) -> Self {
        self.extra_fields.push((name.into(), provider));
        self
    }

    /// Replaces the custom tag providers.
    pub(crate) fn with_extra_fields(mut self, tags: Vec<(String, AccessLogExtraFieldProvider)>) -> Self {
        self.extra_fields = tags;
        self
    }

    /// Installs the skip predicate when present.
    pub(crate) fn with_excluder_opt(mut self, excluder: Option<AccessLogExcluder>) -> Self {
        if excluder.is_some() {
            self.excluder = excluder;
        }
        self
    }

    /// Installs the completion callback when present.
    pub(crate) fn with_completion_hook_opt(mut self, completion_hook: Option<AccessLogCompletionHook>) -> Self {
        if completion_hook.is_some() {
            self.completion_hook = completion_hook;
        }
        self
    }

    /// Installs the skip predicate (checked after sampling admission).
    pub(crate) fn with_excluder(mut self, excluder: AccessLogExcluder) -> Self {
        self.excluder = Some(excluder);
        self
    }

    /// Installs the completion callback invoked after each emitted line.
    pub(crate) fn with_completion_hook(mut self, completion_hook: AccessLogCompletionHook) -> Self {
        self.completion_hook = Some(completion_hook);
        self
    }


    pub(super) fn emit_template(
        &self,
        pattern: &str,
        line: &AccessLogLine<'_>,
        captured: &super::LogCapture,
        status: u16,
    ) {
        let rendered = render_template_line(pattern, line, &self.extra_fields);
        self.sink.emit(&rendered);
        if let Some(done) = &self.completion_hook {
            done(captured, status);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use orion_contracts::{AccessLogMode, LogSink};

    use super::super::{AccessLogRuntime, LogCapture, unix_ms_now};
    use super::{AccessLogFormat, AccessLogLine, render_json_line};

    #[derive(Debug, Default)]
    struct CollectingSink {
        lines: Arc<Mutex<Vec<String>>>,
    }

    impl LogSink for CollectingSink {
        fn emit(&self, line: &str) {
            self.lines.lock().expect("lines lock").push(String::from(line));
        }
    }

    fn capture() -> LogCapture {
        LogCapture {
            method: String::from("GET"),
            path: String::from("/orders?token=abc123456789&user=a@b.example"),
            request_id: String::from("req-1"),
            trace_id: String::new(),
            span_id: String::new(),
            request_body_bytes: 0,
            subject: Some(String::from("user-7")),
            is_sse: false,
        }
    }

    #[test]
    fn json_line_mirrors_kv_fields_with_redaction() {
        let captured = capture();
        let line = render_json_line(AccessLogLine { captured: &captured, status: 200, level: "info", duration_ms: 12, response_body_bytes: 34, error_code: None, slow: false, include_subject: false });
        assert!(line.starts_with("{\"timestamp_ms\":"), "{line}");
        assert!(line.contains("\"method\":\"GET\""), "{line}");
        assert!(line.contains("\"status\":200"), "{line}");
        assert!(line.contains("\"duration_ms\":12"), "{line}");
        assert!(!line.contains("abc123456789"), "query secret redacted: {line}");
        assert!(!line.contains("a@b.example"), "email redacted: {line}");
        assert!(!line.contains("user-7"), "subject omitted by default: {line}");
        assert!(!line.contains("\"slow\""), "slow absent when not slow: {line}");
        let _ = unix_ms_now;
    }

    #[test]
    fn json_format_runtime_emits_json_and_kv_stays_default() {
        let sink = Arc::new(CollectingSink::default());
        let runtime = AccessLogRuntime::new(
            Arc::<CollectingSink>::clone(&sink),
            AccessLogMode::All,
            1_000,
        )
        .with_format(AccessLogFormat::Json);
        runtime.emit_captured(Some(&capture()), 200, 5, 9, None);
        let lines = sink.lines.lock().expect("lines lock").clone();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].starts_with('{'), "json line: {}", lines[0]);

        let kv_sink = Arc::new(CollectingSink::default());
        let kv_runtime = AccessLogRuntime::new(
            Arc::<CollectingSink>::clone(&kv_sink),
            AccessLogMode::All,
            1_000,
        );
        kv_runtime.emit_captured(Some(&capture()), 200, 5, 9, None);
        let kv_lines = kv_sink.lines.lock().expect("lines lock").clone();
        assert!(kv_lines[0].contains("method=GET"), "kv default unchanged: {}", kv_lines[0]);
    }

    #[test]
    fn template_format_substitutes_fields_and_extra_fields() {
        use super::render_template_line;
        let captured = capture();
        let line = AccessLogLine {
            captured: &captured,
            status: 201,
            level: "info",
            duration_ms: 7,
            response_body_bytes: 42,
            error_code: None,
            slow: false,
            include_subject: false,
        };
        let provider: super::AccessLogExtraFieldProvider =
            std::sync::Arc::new(|captured: &LogCapture| format!("{}-tag", captured.method.to_ascii_lowercase()));
        let tags = vec![(String::from("tenant"), provider)];
        let rendered = render_template_line("${method} ${path} ${status} ${tenant} ${missing}!", &line, &tags);
        assert!(rendered.starts_with("GET /orders"), "standard fields substituted: {rendered}");
        assert!(rendered.contains("201"), "status substituted: {rendered}");
        assert!(rendered.contains("get-tag"), "custom tag evaluated: {rendered}");
        assert!(rendered.ends_with('!'), "unknown placeholder renders empty: {rendered}");
    }
}
