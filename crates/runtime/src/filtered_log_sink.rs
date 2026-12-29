//! Longest-prefix target/level filtering [`LogSink`] decorator.

use std::sync::Arc;

use orion_contracts::LogSink;

/// Severity level recognized by [`LogFilterSpec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum LogFilterLevel {
    /// Finest diagnostic level.
    Trace,
    /// Debug level.
    Debug,
    /// Informational level.
    Info,
    /// Warning level.
    Warn,
    /// Error level.
    Error,
    /// Suppresses all records for matching targets.
    Off,
}

impl LogFilterLevel {
    /// Parses a case-insensitive level name (`trace`, `debug`, `info`, `warn`/`warning`, `error`, `off`).
    #[must_use]
    pub fn parse_name(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "trace" => Some(Self::Trace),
            "debug" => Some(Self::Debug),
            "info" => Some(Self::Info),
            "warn" | "warning" => Some(Self::Warn),
            "error" | "err" => Some(Self::Error),
            "off" | "none" => Some(Self::Off),
            _ => None,
        }
    }
}

/// Single prefix override rule inside a [`LogFilterSpec`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogFilterRule {
    /// Target prefix (e.g., `"http"`, `"db.sql"`, `"orion::server"`).
    pub prefix: String,
    /// Minimum level permitted for matching targets.
    pub min_level: LogFilterLevel,
}

/// Composable longest-prefix log filter specification (e.g. `"warn,orion::http=info,orion::auth=debug"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogFilterSpec {
    default_level: LogFilterLevel,
    rules: Vec<LogFilterRule>,
}

impl LogFilterSpec {
    /// Creates a filter spec with `default_level` and no target overrides.
    #[must_use]
    pub const fn new(default_level: LogFilterLevel) -> Self {
        Self {
            default_level,
            rules: Vec::new(),
        }
    }

    /// Adds a target prefix rule to this specification.
    #[must_use]
    pub fn with_rule(mut self, prefix: impl Into<String>, min_level: LogFilterLevel) -> Self {
        let prefix = prefix.into();
        if !prefix.is_empty() {
            self.rules.push(LogFilterRule { prefix, min_level });
        }
        self
    }

    /// Parses comma-separated level directives such as `"warn,orion::http=info,orion::auth=debug"`.
    ///
    /// Invalid tokens are ignored so malformed environment overrides fail safely
    /// to the default level (`Info` unless overridden).
    #[must_use]
    pub fn parse_spec(spec: &str) -> Self {
        let mut out = Self::new(LogFilterLevel::Info);
        for token in spec.split(',') {
            let trimmed = token.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some((prefix, level_str)) = trimmed.split_once('=') {
                let prefix = prefix.trim();
                if !prefix.is_empty()
                    && let Some(level) = LogFilterLevel::parse_name(level_str)
                {
                    out.rules.push(LogFilterRule {
                        prefix: String::from(prefix),
                        min_level: level,
                    });
                }
            } else if let Some(level) = LogFilterLevel::parse_name(trimmed) {
                out.default_level = level;
            }
        }
        out
    }

    /// Returns `true` when a record at `level` for `target` passes the most specific rule.
    #[must_use]
    pub fn matches(&self, level: LogFilterLevel, target: &str) -> bool {
        let mut best_len = 0_usize;
        let mut threshold = self.default_level;
        for rule in &self.rules {
            if matches_target_boundary(target, &rule.prefix) && rule.prefix.len() >= best_len {
                best_len = rule.prefix.len();
                threshold = rule.min_level;
            }
        }
        level != LogFilterLevel::Off && threshold != LogFilterLevel::Off && level >= threshold
    }
}

fn matches_target_boundary(target: &str, prefix: &str) -> bool {
    let Some(rest) = target.strip_prefix(prefix) else {
        return false;
    };
    rest.is_empty()
        || rest.starts_with('.')
        || rest.starts_with('/')
        || rest.starts_with(':')
        || rest.starts_with("::")
}

/// [`LogSink`] decorator filtering records by longest-prefix target and severity level.
pub struct PrefixFilterLogSink {
    inner: Arc<dyn LogSink>,
    spec: LogFilterSpec,
}

impl core::fmt::Debug for PrefixFilterLogSink {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PrefixFilterLogSink")
            .field("spec", &self.spec)
            .finish_non_exhaustive()
    }
}

impl PrefixFilterLogSink {
    /// Wraps `inner` with `spec`.
    #[must_use]
    pub fn new(inner: Arc<dyn LogSink>, spec: LogFilterSpec) -> Self {
        Self { inner, spec }
    }

    /// Emits `line` to the inner sink only when `(level, target)` satisfies the filter.
    pub fn emit_filtered(&self, level: LogFilterLevel, target: &str, line: &str) {
        if self.spec.matches(level, target) {
            self.inner.emit(line);
        }
    }
}

impl LogSink for PrefixFilterLogSink {
    fn emit(&self, line: &str) {
        let level = extract_kv_field(line, "level")
            .and_then(LogFilterLevel::parse_name)
            .unwrap_or(LogFilterLevel::Info);
        let target = extract_kv_field(line, "target").unwrap_or("");
        if self.spec.matches(level, target) {
            self.inner.emit(line);
        }
    }

    fn flush(&self) {
        self.inner.flush();
    }

    fn close(&self) {
        self.inner.close();
    }
}

fn extract_kv_field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    for token in line.split_whitespace() {
        if let Some((k, v)) = token.split_once('=')
            && k == key
        {
            return Some(v.trim_matches('"'));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use orion_contracts::LogSink;

    use super::{LogFilterLevel, LogFilterSpec, PrefixFilterLogSink};
    use crate::ring_log_sink::RingLogSink;

    #[test]
    fn longest_prefix_boundary_matching_and_sink_filtering() {
        let spec = LogFilterSpec::parse_spec("warn,db=error,db.sql=debug,bogus_token");
        assert!(spec.matches(LogFilterLevel::Debug, "db.sql.query"));
        assert!(!spec.matches(LogFilterLevel::Warn, "db.pool"));
        assert!(spec.matches(LogFilterLevel::Error, "db.pool"));
        // Boundary check: `db_other` must NOT match `db`.
        assert!(spec.matches(LogFilterLevel::Warn, "db_other"));

        let ring = Arc::new(RingLogSink::new(16));
        let cloned = Arc::clone(&ring);
        let inner: Arc<dyn LogSink> = cloned;
        let filtered = PrefixFilterLogSink::new(inner, spec);
        filtered.emit("level=info target=db.pool msg=skip");
        filtered.emit("level=debug target=db.sql.query msg=keep");
        filtered.emit_filtered(LogFilterLevel::Error, "db.pool", "typed_error");
        assert_eq!(ring.snapshot(), vec!["level=debug target=db.sql.query msg=keep", "typed_error"]);
    }
}
