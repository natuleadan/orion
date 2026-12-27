//! Log-field escaping that prevents forged records and terminal control injection.

use alloc::string::{String, ToString};

fn push_escaped_char(out: &mut String, character: char) {
    match character {
        '\r' => out.push_str("\\r"),
        '\n' => out.push_str("\\n"),
        '\0' => out.push_str("\\0"),
        '\u{1b}' => out.push_str("\\e"),
        c if is_log_injection_control(c) => {
            use core::fmt::Write as _;
            let _ = write!(out, "\\u{{{:04X}}}", u32::from(c));
        }
        _ => out.push(character),
    }
}

fn is_log_injection_control(character: char) -> bool {
    matches!(
        character,
        '\u{01}'..='\u{1f}'
            | '\u{7f}'..='\u{9f}'
            | '\u{00ad}'
            | '\u{034f}'
            | '\u{061c}'
            | '\u{115f}'..='\u{1160}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2069}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}'
            | '\u{ffa0}'
    )
}

/// Escapes carriage returns, line feeds, NUL, ANSI escapes, other C0/C1
/// controls, bidi controls, and Unicode line/paragraph separators.
///
/// The returned value is safe to embed in structured or line-oriented logs.
#[must_use]
pub fn escape_log_value(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for character in input.chars() {
        push_escaped_char(&mut escaped, character);
    }
    escaped
}

/// Like [`escape_log_value`], stopping before exceeding `max_bytes` of escaped
/// output and appending `"..."` when truncated so adversarial payloads cannot
/// amplify log volume.
#[must_use]
pub fn escape_log_value_bounded(input: &str, max_bytes: usize) -> String {
    const MARKER: &str = "...";
    let mut escaped = String::with_capacity(input.len().min(max_bytes.saturating_add(MARKER.len())));
    let mut single = String::with_capacity(10);
    for character in input.chars() {
        single.clear();
        push_escaped_char(&mut single, character);
        if escaped.len().saturating_add(single.len()) > max_bytes {
            escaped.push_str(MARKER);
            return escaped;
        }
        escaped.push_str(&single);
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
    redact_pii_with_min_digits(input, PII_MIN_DIGITS)
}

/// Like [`redact_pii`] with a caller-chosen digit-run threshold.
#[must_use]
pub fn redact_pii_with_min_digits(input: &str, min_digits: usize) -> String {
    let mut redacted = String::with_capacity(input.len());
    redact_pii_into(input, &mut redacted, RedactionMode::Plain, min_digits);
    redacted
}

/// How [`redact_pii_into`] copies the characters it does not redact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RedactionMode {
    /// Copy verbatim (plain redaction).
    Plain,
    /// Escape control characters while copying (fused redact-then-escape).
    Escaped,
}

/// Appends `input` with PII spans replaced and control characters escaped
/// in the same pass, without an intermediate allocation.
///
/// This is exactly `escape_log_value(&redact_pii(input))` appended to `out`:
/// the redaction constants carry no escapable characters, so escaping each
/// copied character as it is emitted yields the same bytes.
///
/// # Examples
///
/// ```
/// use orion_security::log::write_redacted_escaped;
///
/// let mut line = String::from("note=");
/// write_redacted_escaped(&mut line, "mail user@example.com\nnext");
/// assert_eq!(line, "note=mail [REDACTED]\\nnext");
/// ```
pub fn write_redacted_escaped(out: &mut String, input: &str) {
    redact_pii_into(input, out, RedactionMode::Escaped, PII_MIN_DIGITS);
}

fn redact_pii_into(input: &str, redacted: &mut String, mode: RedactionMode, min_digits: usize) {
    let bytes = input.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index].is_ascii_digit() {
            let end = digit_end(bytes, index);
            if end - index >= min_digits {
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
            if let Some(end) = domain && end > local_end + 1 {
                redacted.push_str(PII_REDACTION);
                index = end;
                continue;
            }
        }
        let Some(character) = input[index..].chars().next() else {
            break;
        };
        if mode == RedactionMode::Escaped {
            push_escaped_char(redacted, character);
        } else {
            redacted.push(character);
        }
        index += character.len_utf8();
    }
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

/// Returns `true` when a log field name always masks its value, whatever
/// its shape (see the sensitive-name masking in [`format_redacted_log`]).
///
/// # Examples
///
/// ```
/// use orion_security::log::is_sensitive_log_name;
///
/// assert!(is_sensitive_log_name("session_token"));
/// assert!(!is_sensitive_log_name("status"));
/// ```
#[must_use]
pub fn is_sensitive_log_name(key: &str) -> bool {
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
        if is_sensitive_log_name(key) {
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
            LogValue::Text(text) if is_sensitive_log_name(key) => line.push_str("***"),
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
            LogValue::Text(text) if is_sensitive_log_name(key) => line.push_str("\"***\""),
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
#[path = "log_tests.rs"]
mod tests;
