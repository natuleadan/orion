//! Bounded multi-metric `Server-Timing` recorder and `Timing-Allow-Origin` policy.

use std::sync::Mutex;

/// Maximum number of `Server-Timing` entries recorded per request (anti-DoS cap).
pub const MAX_SERVER_TIMING_ENTRIES: usize = 32;
const MAX_DESC_BYTES: usize = 128;

/// One sanitized `Server-Timing` metric entry.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ServerTimingMetric {
    /// RFC 9110 metric token (e.g. `"db"`, `"cache"`).
    pub name: String,
    /// Optional duration in microseconds.
    pub dur_us: Option<u64>,
    /// Optional sanitized description string.
    pub desc: Option<String>,
}

/// Thread-safe bounded per-request `Server-Timing` recorder (max 32 entries).
#[derive(Debug, Default)]
pub struct ServerTimingRecorder {
    entries: Mutex<Vec<ServerTimingMetric>>,
}

impl ServerTimingRecorder {
    /// Creates an empty recorder.
    #[must_use]
    pub const fn new() -> Self {
        Self { entries: Mutex::new(Vec::new()) }
    }

    /// Records one metric; invalid tokens or entries beyond `MAX_SERVER_TIMING_ENTRIES` are ignored.
    pub fn record(&self, name: &str, dur_us: Option<u64>, desc: Option<&str>) {
        if name.is_empty() || !name.bytes().all(is_token_byte) {
            return;
        }
        let sanitized_desc = desc.map(sanitize_desc);
        if let Ok(mut list) = self.entries.lock() {
            if list.len() >= MAX_SERVER_TIMING_ENTRIES {
                return;
            }
            list.push(ServerTimingMetric {
                name: String::from(name),
                dur_us,
                desc: sanitized_desc,
            });
        }
    }

    /// Formats all recorded entries into a comma-separated `Server-Timing` header value.
    #[must_use]
    pub fn render_header(&self) -> Option<String> {
        let list = self.entries.lock().ok()?;
        if list.is_empty() {
            return None;
        }
        let mut out = String::new();
        for (idx, m) in list.iter().enumerate() {
            if idx > 0 {
                out.push_str(", ");
            }
            out.push_str(&m.name);
            if let Some(us) = m.dur_us {
                use core::fmt::Write as _;
                let tenths = us / 100;
                let _ = write!(out, ";dur={}.{}", tenths / 10, tenths % 10);
            }
            if let Some(desc) = &m.desc {
                out.push_str(";desc=\"");
                out.push_str(desc);
                out.push('"');
            }
        }
        Some(out)
    }
}

/// Configurable `Timing-Allow-Origin` response header policy.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum TimingAllowOriginPolicy {
    /// Do not emit `Timing-Allow-Origin` (default).
    #[default]
    Off,
    /// Emit `Timing-Allow-Origin: *`.
    Any,
    /// Emit an explicit list of sanitized origins.
    Origins(Vec<String>),
}

impl TimingAllowOriginPolicy {
    /// Formats the `Timing-Allow-Origin` header value when enabled.
    #[must_use]
    pub fn header_value(&self) -> Option<String> {
        match self {
            Self::Off => None,
            Self::Any => Some(String::from("*")),
            Self::Origins(list) => {
                let clean: Vec<&str> = list
                    .iter()
                    .map(String::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && !s.bytes().any(|b| b < 0x20 || b == 0x7f))
                    .collect();
                (!clean.is_empty()).then(|| clean.join(", "))
            }
        }
    }
}

const fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')
}

fn sanitize_desc(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if !ch.is_ascii() || ch.is_control() {
            continue;
        }
        let needed = if ch == '"' || ch == '\\' { 2 } else { 1 };
        if out.len().saturating_add(needed) > MAX_DESC_BYTES {
            break;
        }
        if ch == '"' || ch == '\\' {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{MAX_SERVER_TIMING_ENTRIES, ServerTimingRecorder, TimingAllowOriginPolicy};

    #[test]
    fn bounds_entries_and_sanitizes_desc_and_timing_allow_origin() {
        let rec = ServerTimingRecorder::new();
        rec.record("db", Some(12_340), Some("query \"users\"\r\n"));
        rec.record("bad name", Some(10), None);
        for i in 0..40 {
            rec.record(&format!("m{i}"), Some(100), None);
        }
        let header = rec.render_header().expect("rendered");
        assert!(header.starts_with("db;dur=12.3;desc=\"query \\\"users\\\"\""));
        assert_eq!(header.split(", ").count(), MAX_SERVER_TIMING_ENTRIES);
        assert_eq!(TimingAllowOriginPolicy::Any.header_value().as_deref(), Some("*"));
        assert_eq!(TimingAllowOriginPolicy::Off.header_value(), None);
        assert_eq!(
            TimingAllowOriginPolicy::Origins(vec![
                String::from("https://app.test"),
                String::from("https://evil.test\r\nX-Inject: 1"),
            ])
            .header_value()
            .as_deref(),
            Some("https://app.test")
        );
    }
}
