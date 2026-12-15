//! Log-field escaping that prevents forged records and terminal control injection.

use alloc::string::{String, ToString};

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

/// Escapes a value for embedding inside a JSON string literal.
///
/// Quotes, backslashes, and control characters are escaped so the
/// result can be interpolated between JSON quotes without breaking the
/// document or injecting structure.
#[must_use]
pub fn escape_json_string(value: &str) -> String {
    use core::fmt::Write as _;
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '"' => escaped.push_str("\\\""),
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(escaped, "\\u{:04x}", u32::from(c));
            }
            c => escaped.push(c),
        }
    }
    escaped
}

/// Categories of personally identifiable information removed from log values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PiiKind {
    /// An email address with a local part and a dotted domain.
    Email,
    /// A credential following the `Bearer` scheme.
    BearerToken,
    /// A long digit run resembling a phone or card number.
    LongDigits,
}

/// Replacement text substituted for every detected PII span.
pub const PII_REDACTION: &str = "[REDACTED]";

/// Minimum unbroken digit-run length treated as PII; hyphenated numbers and IP literals are not detected.
pub const PII_MIN_DIGITS: usize = 8;

/// Replaces ASCII email addresses, bearer tokens, and unbroken digit runs of at
/// least [`PII_MIN_DIGITS`] characters. Detection is deterministic; non-ASCII,
/// hyphenated numbers, and IP literals are preserved.
#[must_use]
pub fn redact_pii(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut redacted = String::with_capacity(input.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index].is_ascii_digit() {
            let end = digit_end(bytes, index);
            if end - index >= PII_MIN_DIGITS {
                redacted.push_str(PII_REDACTION);
                index = end;
                continue;
            }
        }
        if index + 7 <= bytes.len()
            && input
                .get(index..index + 7)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("Bearer "))
        {
            let end = token_end(bytes, index + 7);
            if end > index + 7 {
                redacted.push_str("Bearer ");
                redacted.push_str(PII_REDACTION);
                index = end;
                continue;
            }
        }
        if is_email_local(bytes[index]) {
            let local_end = email_local_end(bytes, index);
            let domain = if local_end < bytes.len() && bytes[local_end] == b'@' {
                email_domain_end(bytes, local_end + 1)
            } else {
                None
            };
            if let Some(end) = domain {
                if end > local_end + 1 {
                    redacted.push_str(PII_REDACTION);
                    index = end;
                    continue;
                }
            }
        }
        let Some(character) = input[index..].chars().next() else {
            break;
        };
        redacted.push(character);
        index += character.len_utf8();
    }
    redacted
}

fn digit_end(bytes: &[u8], start: usize) -> usize {
    let mut end = start;
    while end < bytes.len() && bytes[end].is_ascii_digit() {
        end += 1;
    }
    end
}

fn token_end(bytes: &[u8], start: usize) -> usize {
    let mut end = start;
    while end < bytes.len()
        && (bytes[end].is_ascii_alphanumeric()
            || matches!(bytes[end], b'-' | b'_' | b'.' | b'/' | b'+' | b'=' | b'@'))
    {
        end += 1;
    }
    end
}

fn is_email_local(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'+')
}

fn email_local_end(bytes: &[u8], start: usize) -> usize {
    let mut end = start;
    while end < bytes.len() && is_email_local(bytes[end]) {
        end += 1;
    }
    end
}

fn email_domain_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut end = start;
    let mut dots = 0;
    while end < bytes.len() {
        match bytes[end] {
            byte if byte.is_ascii_alphanumeric() || byte == b'-' => end += 1,
            b'.' => {
                dots += 1;
                end += 1;
            }
            _ => break,
        }
    }
    (dots > 0 && end > start).then_some(end)
}

/// Field-name fragments whose values are always masked, whatever
/// their shape (name-based masking complements value-pattern PII
/// redaction: a `session_token=abc` carries no detectable PII
/// pattern, yet must never be emitted).
const SENSITIVE_NAME_FRAGMENTS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "session",
    "apikey",
    "api_key",
    "api-key",
    "authorization",
    "cookie",
    "credential",
    "private",
];

const SENSITIVE_QUERY_EXACT: &[&str] = &[
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "api_key",
    "apikey",
    "key",
    "secret",
    "password",
    "passwd",
    "pwd",
    "auth",
    "authorization",
    "session",
    "session_id",
    "sig",
    "signature",
    "jwt",
    "code",
    "client_secret",
    "private_key",
];

fn is_sensitive_query_key(key: &str) -> bool {
    let lowered = key.to_ascii_lowercase();
    SENSITIVE_QUERY_EXACT.iter().any(|exact| lowered == *exact)
        || SENSITIVE_NAME_FRAGMENTS
            .iter()
            .any(|fragment| lowered.contains(fragment))
}

/// Redacts sensitive query-parameter values from an HTTP request target (`path?query`).
#[must_use]
pub fn redact_query_secrets(target: &str) -> String {
    let Some((base, rest)) = target.split_once('?') else {
        return String::from(target);
    };
    let (query, fragment) = match rest.split_once('#') {
        Some((q, f)) => (q, Some(f)),
        None => (rest, None),
    };
    let mut out = String::with_capacity(target.len());
    out.push_str(base);
    out.push('?');
    for (idx, pair) in query.split('&').enumerate() {
        if idx > 0 {
            out.push('&');
        }
        if let Some((key, val)) = pair.split_once('=') {
            out.push_str(key);
            out.push('=');
            if is_sensitive_query_key(key) {
                out.push_str(PII_REDACTION);
            } else {
                out.push_str(&redact_pii(val));
            }
        } else {
            out.push_str(pair);
        }
    }
    if let Some(frag) = fragment {
        out.push('#');
        out.push_str(frag);
    }
    out
}

fn is_sensitive_name(key: &str) -> bool {
    let lowered = key.to_ascii_lowercase();
    SENSITIVE_NAME_FRAGMENTS.iter().any(|fragment| lowered.contains(fragment))
}

/// Builds a structured log line with field values redacted and escaped.
///
/// Field keys are caller-supplied static names and are emitted verbatim.
/// Values under sensitive field names (see `is_sensitive_name`) are
/// always masked, in addition to value-pattern PII redaction.
#[must_use]
pub fn format_redacted_log(fields: &[(&str, &str)]) -> String {
    let mut line = String::new();
    for (index, (key, value)) in fields.iter().enumerate() {
        if index > 0 {
            line.push(' ');
        }
        line.push_str(key);
        line.push('=');
        if is_sensitive_name(key) {
            line.push_str("***");
        } else {
            line.push_str(&escape_log_value(&redact_pii(value)));
        }
    }
    line
}

/// Typed log field value for [`format_typed_log`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LogValue {
    /// Free text: PII-redacted and escaped like [`format_redacted_log`].
    Text(String),
    /// Always rendered masked, whatever the underlying secret was.
    Redacted,
    /// Signed integer rendered verbatim.
    Number(i64),
    /// Boolean rendered verbatim.
    Bool(bool),
}

/// Builds a structured log line from typed field values.
///
/// Sensitive field names mask `Text` values exactly like
/// [`format_redacted_log`]; `Redacted` always renders `***`.
#[must_use]
pub fn format_typed_log(fields: &[(&str, LogValue)]) -> String {
    let mut line = String::new();
    for (index, (key, value)) in fields.iter().enumerate() {
        if index > 0 {
            line.push(' ');
        }
        line.push_str(key);
        line.push('=');
        match value {
            LogValue::Text(text) if is_sensitive_name(key) => line.push_str("***"),
            LogValue::Text(text) => line.push_str(&escape_log_value(&redact_pii(text))),
            LogValue::Redacted => line.push_str("***"),
            LogValue::Number(number) => line.push_str(&number.to_string()),
            LogValue::Bool(flag) => line.push_str(if *flag { "true" } else { "false" }),
        }
    }
    line
}

/// Builds a single-line JSON log record from typed field values.
///
/// Redaction matches [`format_typed_log`]: sensitive field names mask
/// `Text` values, `Redacted` always renders `"***"`, numbers and booleans
/// render bare, and keys keep caller order. Keys are JSON-escaped verbatim.
#[must_use]
pub fn format_typed_log_json(fields: &[(&str, LogValue)]) -> String {
    let mut line = String::from("{");
    for (index, (key, value)) in fields.iter().enumerate() {
        if index > 0 {
            line.push(',');
        }
        line.push('"');
        line.push_str(&escape_json_string(key));
        line.push_str("\":");
        match value {
            LogValue::Text(text) if is_sensitive_name(key) => line.push_str("\"***\""),
            LogValue::Text(text) => {
                line.push('"');
                line.push_str(&escape_json_string(&redact_pii(text)));
                line.push('"');
            }
            LogValue::Redacted => line.push_str("\"***\""),
            LogValue::Number(number) => line.push_str(&number.to_string()),
            LogValue::Bool(flag) => line.push_str(if *flag { "true" } else { "false" }),
        }
    }
    line.push('}');
    line
}

/// Builds a structured log line, redacting PII and escaping every value.
#[must_use]
pub fn format_structured_log(fields: &[(&str, &str)]) -> String {
    format_redacted_log(fields)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_pii_covers_email_bearer_and_digits() {
        let redacted = redact_pii("mail user@example.com Bearer abc123 call 5551234567");
        assert!(!redacted.contains("user@example.com"), "email removed");
        assert!(!redacted.contains("abc123"), "token removed");
        assert!(!redacted.contains("5551234567"), "digits removed");
        assert_eq!(redacted.matches(PII_REDACTION).count(), 3, "three spans");
    }

    #[test]
    fn typed_log_json_renders_typed_values_with_redaction() {
        let line = format_typed_log_json(&[
            ("message", LogValue::Text(String::from("he said \"hi\""))),
            ("count", LogValue::Number(-42)),
            ("ok", LogValue::Bool(true)),
            ("password", LogValue::Text(String::from("hunter2"))),
            ("token", LogValue::Redacted),
            ("mail", LogValue::Text(String::from("user@example.com"))),
        ]);
        assert!(line.starts_with('{') && line.ends_with('}'), "object shape: {line}");
        assert!(line.contains("\"message\":\"he said \\\"hi\\\"\""), "escaped text: {line}");
        assert!(line.contains("\"count\":-42"), "bare number: {line}");
        assert!(line.contains("\"ok\":true"), "bare bool: {line}");
        assert!(line.contains("\"password\":\"***\""), "sensitive masked: {line}");
        assert!(line.contains("\"token\":\"***\""), "redacted variant: {line}");
        assert!(!line.contains("example.com"), "pii redacted: {line}");
        assert!(!line.contains('\n'), "single line: {line}");
    }

    #[test]
    fn json_string_escaping_covers_quotes_backslash_and_controls() {
        let escaped = escape_json_string("a\"b\\c\n\u{1}");
        assert_eq!(escaped, "a\\\"b\\\\c\\n\\u0001", "json escaped");
    }

    #[test]
    fn structured_logs_are_pii_free_by_default() {
        let line = format_structured_log(&[("email", "a@b.co"), ("note", "Bearer xyz")]);
        assert!(!line.contains("a@b.co"), "email absent");
        assert!(!line.contains("xyz"), "token absent");
        assert_eq!(
            line,
            "email=[REDACTED] note=Bearer [REDACTED]",
            "redacted line"
        );
        assert_eq!(
            format_redacted_log(&[("email", "a@b.co")]),
            format_structured_log(&[("email", "a@b.co")]),
            "both builders agree"
        );
    }

    #[test]
    fn sensitive_field_names_mask_values_without_pii_shape() {
        let line = format_redacted_log(&[
            ("session_token", "abc"),
            ("user_password", "hunter2"),
            ("note", "hello"),
        ]);
        assert!(line.contains("session_token=***"), "token masked by name: {line}");
        assert!(line.contains("user_password=***"), "password masked by name: {line}");
        assert!(line.contains("note=hello"), "ordinary field untouched: {line}");
        assert!(!line.contains("hunter2") && !line.contains("abc"), "secrets absent: {line}");

        let typed = format_typed_log(&[
            ("attempts", LogValue::Number(3)),
            ("ok", LogValue::Bool(true)),
            ("api_key", LogValue::Text(String::from("zzz"))),
            ("hint", LogValue::Redacted),
            ("msg", LogValue::Text(String::from("hi"))),
        ]);
        assert!(typed.contains("attempts=3"), "number rendered: {typed}");
        assert!(typed.contains("ok=true"), "bool rendered: {typed}");
        assert!(typed.contains("api_key=***"), "typed text masked by name: {typed}");
        assert!(typed.contains("hint=***"), "redacted variant masked: {typed}");
        assert!(typed.contains("msg=hi"), "typed text rendered: {typed}");
    }

    #[test]
    fn redact_query_secrets_masks_sensitive_params_and_preserves_safe_ones() {
        assert_eq!(redact_query_secrets("/orders"), "/orders");
        assert_eq!(
            redact_query_secrets("/cb?token=tok1&page=2&API_KEY=k9#done"),
            "/cb?token=[REDACTED]&page=2&API_KEY=[REDACTED]#done"
        );
        assert_eq!(
            redact_query_secrets("/reset?pwd=abc&secret=xyz&flag"),
            "/reset?pwd=[REDACTED]&secret=[REDACTED]&flag"
        );
    }
}
