//! Sans-I/O OTLP/JSON log batch encoder (`#![no_std]` + `alloc`, `feature = "otel"`).
//!
//! Renders `resourceLogs` payloads compatible with `/v1/logs` collectors without
//! linking any external telemetry SDK or performing network I/O.

use alloc::string::{String, ToString};

use super::otlp::{push_escaped_json, push_escaped_redacted, push_hex_lower};

/// OTLP severity number aligned with OpenTelemetry Logs Data Model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[repr(u8)]
pub enum OtlpSeverity {
    /// Trace (`1`).
    Trace = 1,
    /// Debug (`5`).
    Debug = 5,
    /// Info (`9`).
    Info = 9,
    /// Warn (`13`).
    Warn = 13,
    /// Error (`17`).
    Error = 17,
    /// Fatal (`21`).
    Fatal = 21,
}

impl OtlpSeverity {
    /// Returns the OTLP numeric severity value.
    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Self::Trace => 1,
            Self::Debug => 5,
            Self::Info => 9,
            Self::Warn => 13,
            Self::Error => 17,
            Self::Fatal => 21,
        }
    }

    /// Returns the canonical uppercase severity text.
    #[must_use]
    pub const fn text(self) -> &'static str {
        match self {
            Self::Trace => "TRACE",
            Self::Debug => "DEBUG",
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
            Self::Fatal => "FATAL",
        }
    }
}

/// Single log record to encode into an OTLP/JSON `/v1/logs` batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtlpLogRecord<'a> {
    /// Observation timestamp in unix nanoseconds.
    pub time_unix_nano: u64,
    /// Log severity.
    pub severity: OtlpSeverity,
    /// Log message body.
    pub body: &'a str,
    /// Optional correlated 16-byte trace identifier.
    pub trace_id: Option<[u8; 16]>,
    /// Optional correlated 8-byte span identifier.
    pub span_id: Option<[u8; 8]>,
    /// Additional string key-value attributes.
    pub attributes: &'a [(&'a str, &'a str)],
}

/// Renders a slice of [`OtlpLogRecord`] values into a compact OTLP/JSON `resourceLogs` document.
#[must_use]
pub fn render_otlp_logs_json(records: &[OtlpLogRecord<'_>], service_name: Option<&str>) -> String {
    let mut out = String::from("{\"resourceLogs\":[{\"resource\":{\"attributes\":[");
    if let Some(name) = service_name.filter(|s| !s.is_empty()) {
        out.push_str("{\"key\":\"service.name\",\"value\":{\"stringValue\":\"");
        push_escaped_json(&mut out, name);
        out.push_str("\"}}");
    }
    out.push_str("]},\"scopeLogs\":[{\"scope\":{\"name\":\"orion\"},\"logRecords\":[");
    for (idx, rec) in records.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"timeUnixNano\":\"");
        out.push_str(&rec.time_unix_nano.to_string());
        out.push_str("\",\"severityNumber\":");
        out.push_str(&rec.severity.number().to_string());
        out.push_str(",\"severityText\":\"");
        out.push_str(rec.severity.text());
        out.push_str("\",\"body\":{\"stringValue\":\"");
        push_escaped_redacted(&mut out, "", rec.body);
        out.push_str("\"}");
        if let Some(tid) = rec.trace_id {
            out.push_str(",\"traceId\":\"");
            push_hex_lower(&mut out, &tid);
            out.push('"');
        }
        if let Some(sid) = rec.span_id {
            out.push_str(",\"spanId\":\"");
            push_hex_lower(&mut out, &sid);
            out.push('"');
        }
        if !rec.attributes.is_empty() {
            out.push_str(",\"attributes\":[");
            for (a_idx, (k, v)) in rec.attributes.iter().enumerate() {
                if a_idx > 0 {
                    out.push(',');
                }
                out.push_str("{\"key\":\"");
                push_escaped_json(&mut out, k);
                out.push_str("\",\"value\":{\"stringValue\":\"");
                push_escaped_redacted(&mut out, k, v);
                out.push_str("\"}}");
            }
            out.push(']');
        }
        out.push('}');
    }
    out.push_str("]}]}]}");
    out
}

#[cfg(test)]
mod tests {
    use super::{OtlpLogRecord, OtlpSeverity, render_otlp_logs_json};

    #[test]
    fn renders_otlp_logs_json_with_trace_correlation_and_escaping() {
        let rec = OtlpLogRecord {
            time_unix_nano: 1_700_000_000_000_000_000,
            severity: OtlpSeverity::Warn,
            body: "quota \"near\" cap",
            trace_id: Some([0xab; 16]),
            span_id: Some([0xcd; 8]),
            attributes: &[("component", "ingest")],
        };
        let doc = render_otlp_logs_json(&[rec], Some("orders-api"));
        assert!(doc.contains("\"resourceLogs\""));
        assert!(doc.contains("\"service.name\",\"value\":{\"stringValue\":\"orders-api\"}"));
        assert!(doc.contains("\"severityNumber\":13,\"severityText\":\"WARN\""));
        assert!(doc.contains("\"stringValue\":\"quota \\\"near\\\" cap\""));
        assert!(doc.contains("\"traceId\":\"abababababababababababababababab\""));
        assert!(doc.contains("\"spanId\":\"cdcdcdcdcdcdcdcd\""));
        assert!(doc.contains("\"key\":\"component\",\"value\":{\"stringValue\":\"ingest\"}"));
    }
}
