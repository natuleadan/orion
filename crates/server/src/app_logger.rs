//! Structured opt-in application logger over [`orion_contracts::LogSink`].
//!
//! Emits severity-filtered, correlation-aware, PII-redacted records using
//! `orion_security::log::format_typed_log` without linking an external logging crate.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use orion_contracts::{LogLevel, LogSink, TraceContext};
use orion_security::log::LogValue;

use crate::access_log::hex_bytes;

const RESERVED_KEYS: &[&str] = &[
    "timestamp_ms",
    "level",
    "target",
    "message",
    "request_id",
    "trace_id",
    "span_id",
];

/// Wire format of one emitted log record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum LogOutputFormat {
    /// Space-separated `key=value` pairs (the default shape).
    #[default]
    KeyValue,
    /// Single-line JSON object with the same field order and redaction.
    Json,
}

/// Correlation-aware application logger built on [`LogSink`] and PII redaction.
#[derive(Clone)]
pub struct AppLogger {
    sink: Arc<dyn LogSink>,
    min_level: Arc<AtomicU8>,
    target: String,
    request_id: Option<String>,
    trace: Option<TraceContext>,
    output_format: LogOutputFormat,
}

impl AppLogger {
    /// Returns the underlying sink (for wiring reporting consumers).
    #[must_use]
    pub fn sink(&self) -> Arc<dyn LogSink> {
        Arc::clone(&self.sink)
    }
}

const fn level_to_u8(level: LogLevel) -> u8 {
    match level {
        LogLevel::Trace => 0,
        LogLevel::Debug => 1,
        LogLevel::Info => 2,
        LogLevel::Warn => 3,
        LogLevel::Fatal => 5,
        LogLevel::Panic => 6,
        LogLevel::Error | _ => 4,
    }
}

const fn u8_to_level(raw: u8) -> LogLevel {
    match raw {
        0 => LogLevel::Trace,
        1 => LogLevel::Debug,
        2 => LogLevel::Info,
        3 => LogLevel::Warn,
        4 => LogLevel::Error,
        5 => LogLevel::Fatal,
        _ => LogLevel::Panic,
    }
}

impl fmt::Debug for AppLogger {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AppLogger")
            .field("min_level", &self.min_level())
            .field("target", &self.target)
            .field("has_request_id", &self.request_id.is_some())
            .field("has_trace", &self.trace.is_some())
            .field("output_format", &self.output_format)
            .finish_non_exhaustive()
    }
}

impl AppLogger {
    /// Creates an application logger writing filtered records to `sink`.
    #[must_use]
    pub fn new(sink: Arc<dyn LogSink>, min_level: LogLevel) -> Self {
        Self {
            sink,
            min_level: Arc::new(AtomicU8::new(level_to_u8(min_level))),
            target: String::from("app"),
            request_id: None,
            trace: None,
            output_format: LogOutputFormat::KeyValue,
        }
    }

    /// Returns a cloned logger scoped to `target`.
    #[must_use]
    pub fn with_target(&self, target: impl Into<String>) -> Self {
        let mut next = self.clone();
        next.target = target.into();
        next
    }

    /// Returns a cloned logger attaching `request_id` to every emitted record.
    #[must_use]
    pub fn with_request_id(&self, request_id: impl Into<String>) -> Self {
        let mut next = self.clone();
        next.request_id = Some(request_id.into());
        next
    }

    /// Returns a cloned logger attaching `trace` (`trace_id` and `span_id`) to records.
    #[must_use]
    pub fn with_trace(&self, trace: TraceContext) -> Self {
        let mut next = self.clone();
        next.trace = Some(trace);
        next
    }

    /// Returns a cloned logger emitting records in `format`.
    #[must_use]
    pub fn with_output_format(&self, format: LogOutputFormat) -> Self {
        let mut next = self.clone();
        next.output_format = format;
        next
    }

    /// Returns the wire format this logger emits.
    #[must_use]
    pub const fn output_format(&self) -> LogOutputFormat {
        self.output_format
    }

    /// Updates the minimum severity across all cloned logger handles.
    pub fn set_min_level(&self, min_level: LogLevel) {
        self.min_level.store(level_to_u8(min_level), Ordering::Release);
    }

    /// Returns the minimum severity admitted by this logger.
    #[must_use]
    pub fn min_level(&self) -> LogLevel {
        u8_to_level(self.min_level.load(Ordering::Acquire))
    }

    /// Emits one structured record when `level` meets `min_level`.
    pub fn log(&self, level: LogLevel, message: &str, fields: &[(&str, LogValue)]) {
        if level < self.min_level() {
            return;
        }
        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |duration| i64::try_from(duration.as_millis()).unwrap_or(i64::MAX));
        let effective_trace = self.trace.or_else(crate::trace_scope::current_ambient_trace);
        let effective_request_id = self
            .request_id
            .clone()
            .or_else(crate::trace_scope::current_ambient_request_id);
        let trace_id = effective_trace.map_or_else(String::new, |ctx| hex_bytes(&ctx.trace_id));
        let span_id = effective_trace.map_or_else(String::new, |ctx| hex_bytes(&ctx.span_id));
        let mut entries: Vec<(&str, LogValue)> = Vec::with_capacity(7 + fields.len());
        entries.push(("timestamp_ms", LogValue::Number(timestamp_ms)));
        entries.push(("level", LogValue::Text(String::from(level.as_str()))));
        entries.push(("target", LogValue::Text(self.target.clone())));
        entries.push(("message", LogValue::Text(String::from(message))));
        entries.push((
            "request_id",
            LogValue::Text(effective_request_id.unwrap_or_default()),
        ));
        entries.push(("trace_id", LogValue::Text(trace_id)));
        entries.push(("span_id", LogValue::Text(span_id)));
        for (name, value) in fields {
            if !RESERVED_KEYS.contains(name) {
                entries.push((*name, value.clone()));
            }
        }
        // Ambient task-local fields (logc-style scopes) ride along unless the
        // caller already supplied the same name explicitly.
        let ambient_owned: Vec<(String, LogValue)> = crate::trace_scope::current_ambient_log_fields()
            .into_iter()
            .filter(|(name, _)| {
                !RESERVED_KEYS.contains(&name.as_str())
                    && !fields.iter().any(|(explicit, _)| *explicit == name)
            })
            .map(|(name, value)| (name, LogValue::Text(value)))
            .collect();
        for (name, value) in &ambient_owned {
            entries.push((name.as_str(), value.clone()));
        }
        let formatted = match self.output_format {
            LogOutputFormat::Json => orion_security::log::format_typed_log_json(&entries),
            _ => orion_security::log::format_typed_log(&entries),
        };
        self.sink.emit(&formatted);
    }

    /// Emits a `trace`-level record.
    pub fn trace(&self, message: &str, fields: &[(&str, LogValue)]) {
        self.log(LogLevel::Trace, message, fields);
    }

    /// Emits a `debug`-level record.
    pub fn debug(&self, message: &str, fields: &[(&str, LogValue)]) {
        self.log(LogLevel::Debug, message, fields);
    }

    /// Emits an `info`-level record.
    pub fn info(&self, message: &str, fields: &[(&str, LogValue)]) {
        self.log(LogLevel::Info, message, fields);
    }

    /// Emits a `warn`-level record.
    pub fn warn(&self, message: &str, fields: &[(&str, LogValue)]) {
        self.log(LogLevel::Warn, message, fields);
    }

    /// Emits an `error`-level record.
    pub fn error(&self, message: &str, fields: &[(&str, LogValue)]) {
        self.log(LogLevel::Error, message, fields);
    }

    /// Emits a `fatal`-level record and flushes the sink.
    ///
    /// Unlike process-terminating loggers, this does not exit the process:
    /// the embedding application decides how to stop after logging.
    pub fn fatal(&self, message: &str, fields: &[(&str, LogValue)]) {
        self.log(LogLevel::Fatal, message, fields);
        self.sink.flush();
    }

    /// Emits a `panic`-level record, flushes the sink, then panics with
    /// `message`.
    ///
    /// # Panics
    ///
    /// Always panics with `message` after emitting the record.
    pub fn panic(&self, message: &str, fields: &[(&str, LogValue)]) -> ! {
        self.log(LogLevel::Panic, message, fields);
        self.sink.flush();
        panic!("{message}");
    }

    /// Flushes the underlying sink.
    pub fn flush(&self) {
        self.sink.flush();
    }

    /// Closes the underlying sink.
    pub fn close(&self) {
        self.sink.close();
    }
}

static GLOBAL_LOGGER: std::sync::OnceLock<Arc<AppLogger>> = std::sync::OnceLock::new();

/// Installs the process-wide default logger. Returns `true` when this call
/// installed it (first call wins; later calls are no-ops).
pub fn set_global_logger(logger: AppLogger) -> bool {
    GLOBAL_LOGGER.set(Arc::new(logger)).is_ok()
}

/// Returns the process-wide default logger, when installed.
#[must_use]
pub fn global_logger() -> Option<Arc<AppLogger>> {
    GLOBAL_LOGGER.get().cloned()
}

/// Emits a `trace` record through the global logger, when installed.
pub fn log_trace(message: &str, fields: &[(&str, LogValue)]) {
    if let Some(logger) = global_logger() {
        logger.trace(message, fields);
    }
}

/// Emits a `debug` record through the global logger, when installed.
pub fn log_debug(message: &str, fields: &[(&str, LogValue)]) {
    if let Some(logger) = global_logger() {
        logger.debug(message, fields);
    }
}

/// Emits an `info` record through the global logger, when installed.
pub fn log_info(message: &str, fields: &[(&str, LogValue)]) {
    if let Some(logger) = global_logger() {
        logger.info(message, fields);
    }
}

/// Emits a `warn` record through the global logger, when installed.
pub fn log_warn(message: &str, fields: &[(&str, LogValue)]) {
    if let Some(logger) = global_logger() {
        logger.warn(message, fields);
    }
}

/// Emits an `error` record through the global logger, when installed.
pub fn log_error(message: &str, fields: &[(&str, LogValue)]) {
    if let Some(logger) = global_logger() {
        logger.error(message, fields);
    }
}

/// Emits a `fatal` record (and flushes) through the global logger, when installed.
pub fn log_fatal(message: &str, fields: &[(&str, LogValue)]) {
    if let Some(logger) = global_logger() {
        logger.fatal(message, fields);
    }
}

/// Emits a `panic` record through the global logger (when installed), then
/// panics with `message`.
///
/// # Panics
///
/// Always panics with `message`, after logging when a logger is installed.
pub fn log_panic(message: &str, fields: &[(&str, LogValue)]) -> ! {
    match global_logger() {
        Some(logger) => logger.panic(message, fields),
        None => panic!("{message}"),
    }
}
