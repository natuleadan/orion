//! Byte-bounded typed log formatting with fixed redaction and escaping.

use core::fmt::Write as _;
use alloc::string::{String, ToString};

use super::{
    LogValue, escape_json_string, escape_log_value_bounded, is_sensitive_log_name, redact_pii,
};

/// Default maximum escaped bytes per text field in typed log records.
pub const DEFAULT_TYPED_LOG_FIELD_BYTES: usize = 4_096;

fn escape_json_bounded(input: &str, max_bytes: usize) -> String {
    const MARKER: &str = "...";
    let mut out = String::with_capacity(input.len().min(max_bytes.saturating_add(MARKER.len())));
    for character in input.chars() {
        let piece = escape_json_string(&character.to_string());
        if out.len().saturating_add(piece.len()) > max_bytes {
            out.push_str(MARKER);
            return out;
        }
        out.push_str(&piece);
    }
    out
}

fn bounded_prefix(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut end = max_bytes;
    while !input.is_char_boundary(end) {
        end -= 1;
    }
    &input[..end]
}

fn is_hex_trace_field(key: &str, value: &str) -> bool {
    matches!(key, "trace_id" | "span_id") && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Formats typed fields with text fields capped at `max_field_bytes`.
#[must_use]
pub fn format_typed_log_bounded(fields: &[(&str, LogValue)], max_field_bytes: usize) -> String {
    let mut line = String::new();
    for (index, (key, value)) in fields.iter().enumerate() {
        if index > 0 {
            line.push(' ');
        }
        line.push_str(key);
        line.push('=');
        match value {
            LogValue::Text(_) if is_sensitive_log_name(key) => line.push_str("***"),
            LogValue::Text(text) if is_hex_trace_field(key, text) => {
                line.push_str(&escape_log_value_bounded(text, max_field_bytes));
            }
            LogValue::Text(text) => {
                let redacted = redact_pii(bounded_prefix(text, max_field_bytes.saturating_mul(8)));
                line.push_str(&escape_log_value_bounded(&redacted, max_field_bytes));
            }
            LogValue::Redacted => line.push_str("***"),
            LogValue::Number(number) => { let _ = write!(line, "{number}"); }
            LogValue::Bool(flag) => line.push_str(if *flag { "true" } else { "false" }),
        }
    }
    line
}

/// Formats a single-line JSON record with text fields capped at `max_field_bytes`.
#[must_use]
pub fn format_typed_log_json_bounded(fields: &[(&str, LogValue)], max_field_bytes: usize) -> String {
    let mut line = String::from("{");
    for (index, (key, value)) in fields.iter().enumerate() {
        if index > 0 {
            line.push(',');
        }
        line.push('"');
        line.push_str(&escape_json_string(key));
        line.push_str("\":");
        match value {
            LogValue::Text(_) if is_sensitive_log_name(key) => line.push_str("\"***\""),
            LogValue::Text(text) if is_hex_trace_field(key, text) => {
                line.push('"');
                line.push_str(&escape_json_bounded(text, max_field_bytes));
                line.push('"');
            }
            LogValue::Text(text) => {
                let redacted = redact_pii(bounded_prefix(text, max_field_bytes.saturating_mul(8)));
                line.push('"');
                line.push_str(&escape_json_bounded(&redacted, max_field_bytes));
                line.push('"');
            }
            LogValue::Redacted => line.push_str("\"***\""),
            LogValue::Number(number) => { let _ = write!(line, "{number}"); }
            LogValue::Bool(flag) => line.push_str(if *flag { "true" } else { "false" }),
        }
    }
    line.push('}');
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_typed_formats_cap_adversarial_payloads() {
        let huge = "x\\n".repeat(2_000);
        let line = format_typed_log_bounded(&[("msg", LogValue::Text(huge.clone()))], 64);
        assert!(line.len() < 128, "line bounded: {}", line.len());
        assert!(line.ends_with("..."), "truncation marker present");
        let json = format_typed_log_json_bounded(&[("msg", LogValue::Text(huge))], 64);
        assert!(json.len() < 140, "json bounded: {}", json.len());
        assert!(json.contains("..."));
        let sensitive = format_typed_log_bounded(&[("password", LogValue::Text(String::from("secret")))], 64);
        assert_eq!(sensitive, "password=***");
    }
}
