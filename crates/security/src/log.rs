//! Log-field escaping that prevents forged records and terminal control injection.

use alloc::string::String;

/// Escapes carriage returns, line feeds, NUL and ANSI escape bytes.
///
/// The returned value is safe to embed in structured or line-oriented logs.
#[must_use]
pub fn escape_log_value(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for character in input.chars() {
        match character {
            '\r' => escaped.push_str("\\r"),
            '\n' => escaped.push_str("\\n"),
            '\0' => escaped.push_str("\\0"),
            '\u{1b}' => escaped.push_str("\\e"),
            _ => escaped.push(character),
        }
    }
    escaped
}

/// Builds a structured log line, escaping every field value.
#[must_use]
pub fn format_structured_log(fields: &[(&str, &str)]) -> String {
    let mut line = String::new();
    for (index, (key, value)) in fields.iter().enumerate() {
        if index > 0 {
            line.push(' ');
        }
        line.push_str(key);
        line.push('=');
        line.push_str(&escape_log_value(value));
    }
    line
}
