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

/// Builds a structured log line with field values redacted and escaped.
///
/// Field keys are caller-supplied static names and are emitted verbatim.
#[must_use]
pub fn format_redacted_log(fields: &[(&str, &str)]) -> String {
    let mut line = String::new();
    for (index, (key, value)) in fields.iter().enumerate() {
        if index > 0 {
            line.push(' ');
        }
        line.push_str(key);
        line.push('=');
        line.push_str(&escape_log_value(&redact_pii(value)));
    }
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
}
