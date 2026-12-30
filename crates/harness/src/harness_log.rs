//! Structured [`CapturingLogSink`] for deterministic log assertions in tests.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;

use orion_codec::json::{JsonValue, parse_json};
use orion_contracts::LogSink;

const DEFAULT_MAX_CAPTURED: usize = 4_096;

/// One structured log entry captured by [`CapturingLogSink`].
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct CapturedLogEntry {
    /// Raw emitted line verbatim.
    pub raw: String,
    /// Parsed `level` field if present.
    pub level: Option<String>,
    /// Parsed `target` field if present.
    pub target: Option<String>,
    /// Parsed `message` (or `msg`) field if present.
    pub message: Option<String>,
    /// Parsed structured fields (JSON object or best-effort `key=value` tokens).
    pub fields: BTreeMap<String, JsonValue>,
}

impl CapturedLogEntry {
    /// Looks up a structured field by key.
    #[must_use]
    pub fn field(&self, key: &str) -> Option<&JsonValue> {
        self.fields.get(key)
    }

    /// Looks up a string-valued structured field by key.
    #[must_use]
    pub fn field_str(&self, key: &str) -> Option<&str> {
        match self.fields.get(key) {
            Some(JsonValue::String(s)) => Some(s.as_str()),
            _ => None,
        }
    }
}

/// Thread-safe, bounded [`LogSink`] capturing structured log entries for test assertions.
#[derive(Debug)]
pub struct CapturingLogSink {
    max_entries: usize,
    entries: Mutex<VecDeque<CapturedLogEntry>>,
}

impl Default for CapturingLogSink {
    fn default() -> Self {
        Self::new()
    }
}

impl CapturingLogSink {
    /// Creates a sink bounded to 4,096 entries.
    #[must_use]
    pub const fn new() -> Self {
        Self::with_capacity(DEFAULT_MAX_CAPTURED)
    }

    /// Creates a sink bounded to `max_entries` (clamped to `>= 1`).
    #[must_use]
    pub const fn with_capacity(max_entries: usize) -> Self {
        let cap = if max_entries == 0 { 1 } else { max_entries };
        Self {
            max_entries: cap,
            entries: Mutex::new(VecDeque::new()),
        }
    }

    /// Returns a cloned snapshot of all captured entries.
    #[must_use]
    pub fn entries(&self) -> Vec<CapturedLogEntry> {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .cloned()
            .collect()
    }

    /// Returns all entries matching `predicate`.
    #[must_use]
    pub fn filter<F>(&self, predicate: F) -> Vec<CapturedLogEntry>
    where
        F: Fn(&CapturedLogEntry) -> bool,
    {
        self.entries()
            .into_iter()
            .filter(|e| predicate(e))
            .collect()
    }

    /// Returns the first entry matching `predicate`.
    #[must_use]
    pub fn find<F>(&self, predicate: F) -> Option<CapturedLogEntry>
    where
        F: Fn(&CapturedLogEntry) -> bool,
    {
        self.entries().into_iter().find(|e| predicate(e))
    }

    /// Asserts that at least one captured entry satisfies `predicate`.
    ///
    /// # Panics
    ///
    /// Panics with `context` and the captured count if no matching entry exists.
    pub fn assert_logged<F>(&self, predicate: F, context: &str)
    where
        F: Fn(&CapturedLogEntry) -> bool,
    {
        let snapshot = self.entries();
        assert!(
            snapshot.iter().any(predicate),
            "expected matching log entry ({context}); captured {} entries",
            snapshot.len()
        );
    }

    /// Asserts that no captured entry satisfies `predicate`.
    ///
    /// # Panics
    ///
    /// Panics with `context` and the offending raw line if a matching entry exists.
    pub fn assert_not_logged<F>(&self, predicate: F, context: &str)
    where
        F: Fn(&CapturedLogEntry) -> bool,
    {
        let snapshot = self.entries();
        if let Some(offending) = snapshot.iter().find(|e| predicate(e)) {
            panic!(
                "unexpected matching log entry ({context}): {}",
                offending.raw
            );
        }
    }

    /// Removes all captured entries.
    pub fn clear(&self) {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    /// Returns the current number of captured entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Returns `true` when no entries have been captured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl LogSink for CapturingLogSink {
    fn emit(&self, line: &str) {
        let entry = parse_entry(line);
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() >= self.max_entries {
            let _ = guard.pop_front();
        }
        guard.push_back(entry);
    }
}

fn parse_entry(line: &str) -> CapturedLogEntry {
    let raw = String::from(line);
    if let Ok(JsonValue::Object(fields)) = parse_json(line) {
        let level = str_field(&fields, "level");
        let target = str_field(&fields, "target");
        let message = str_field(&fields, "message").or_else(|| str_field(&fields, "msg"));
        return CapturedLogEntry {
            raw,
            level,
            target,
            message,
            fields,
        };
    }
    let mut fields = BTreeMap::new();
    for token in line.split_whitespace() {
        if let Some((k, v)) = token.split_once('=')
            && !k.is_empty()
        {
            fields.insert(
                String::from(k),
                JsonValue::String(String::from(v.trim_matches('"'))),
            );
        }
    }
    let level = str_field(&fields, "level");
    let target = str_field(&fields, "target");
    let message = str_field(&fields, "message").or_else(|| str_field(&fields, "msg"));
    CapturedLogEntry {
        raw,
        level,
        target,
        message,
        fields,
    }
}

fn str_field(fields: &BTreeMap<String, JsonValue>, key: &str) -> Option<String> {
    match fields.get(key) {
        Some(JsonValue::String(s)) => Some(s.clone()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::CapturingLogSink;
    use orion_contracts::LogSink;

    #[test]
    fn captures_json_and_kv_logs_with_structured_assertions() {
        let sink = CapturingLogSink::with_capacity(8);
        sink.emit(r#"{"level":"info","target":"http","message":"request done","status":200}"#);
        sink.emit("level=warn target=drain msg=slow_peer");

        assert_eq!(sink.len(), 2);
        sink.assert_logged(
            |e| e.level.as_deref() == Some("info") && e.message.as_deref() == Some("request done"),
            "json info entry",
        );
        sink.assert_logged(
            |e| e.level.as_deref() == Some("warn") && e.field_str("target") == Some("drain"),
            "kv warn entry",
        );
        sink.assert_not_logged(|e| e.level.as_deref() == Some("error"), "no error logged");
        assert_eq!(sink.filter(|e| e.level.as_deref() == Some("warn")).len(), 1);
        assert!(sink.find(|e| e.field_str("target") == Some("http")).is_some());

        let small = CapturingLogSink::with_capacity(2);
        small.emit("level=info msg=one");
        small.emit("level=info msg=two");
        small.emit("level=info msg=three");
        assert_eq!(small.len(), 2);
        small.assert_not_logged(|e| e.message.as_deref() == Some("one"), "evicted");
        small.clear();
        assert!(small.is_empty());
    }
}
