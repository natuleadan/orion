//! Extended secret-pattern redaction complementing [`crate::log::redact_pii`].
//!
//! Scrubs `Basic <base64>` credentials and case-insensitive `key=value` / `key: value`
//! assignments (including compound keys such as `db_password`, `access_token`,
//! `x-api-key` and quoted/JSON values) in addition to `Bearer`, email, and numeric PII.

use alloc::string::String;

use crate::log::{PII_REDACTION, redact_pii};

const SECRET_ASSIGN_KEYS: &[&str] = &[
    "authorization",
    "credential",
    "password",
    "passwd",
    "secret",
    "api_key",
    "api-key",
    "apikey",
    "cookie",
    "token",
];

/// Redacts `Basic` credentials, inline sensitive `key=value` / `key: value`
/// secrets (including compound keys and quoted/JSON values), and all PII
/// patterns covered by [`redact_pii`].
#[must_use]
pub fn redact_secrets(input: &str) -> String {
    let first_pass = redact_pii(input);
    let mut out = String::with_capacity(first_pass.len());
    let bytes = first_pass.as_bytes();
    let mut idx = 0_usize;

    while idx < bytes.len() {
        if let Some(after_basic) = match_basic_auth(bytes, idx) {
            out.push_str(&first_pass[idx..after_basic]);
            let end = consume_secret_value(bytes, after_basic);
            out.push_str(PII_REDACTION);
            idx = end;
            continue;
        }
        if let Some((after_sep, quote_byte)) = match_secret_assignment(bytes, idx) {
            out.push_str(&first_pass[idx..after_sep]);
            let end = consume_quoted_or_bare(bytes, after_sep, quote_byte);
            out.push_str(PII_REDACTION);
            idx = end;
            continue;
        }
        let ch = first_pass[idx..].chars().next().unwrap_or('\0');
        out.push(ch);
        idx += ch.len_utf8();
    }
    out
}

fn is_basic_boundary_before(bytes: &[u8], idx: usize) -> bool {
    idx == 0 || !(bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_')
}

fn is_key_boundary_before(bytes: &[u8], idx: usize) -> bool {
    // Allow `_` and `-` before key suffixes so `db_password`, `access_token`, `x-api-key` match.
    idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric()
}

fn match_basic_auth(bytes: &[u8], idx: usize) -> Option<usize> {
    if !is_basic_boundary_before(bytes, idx) || idx + 6 > bytes.len() {
        return None;
    }
    if bytes[idx..idx + 5].eq_ignore_ascii_case(b"basic") && bytes[idx + 5] == b' ' {
        let mut val_start = idx + 6;
        while val_start < bytes.len() && bytes[val_start] == b' ' {
            val_start += 1;
        }
        if val_start < bytes.len() && is_secret_value_byte(bytes[val_start]) {
            return Some(val_start);
        }
    }
    None
}

fn match_secret_assignment(bytes: &[u8], idx: usize) -> Option<(usize, Option<u8>)> {
    if !is_key_boundary_before(bytes, idx) {
        return None;
    }
    for key in SECRET_ASSIGN_KEYS {
        let kbytes = key.as_bytes();
        let klen = kbytes.len();
        if idx + klen + 1 > bytes.len() {
            continue;
        }
        if !bytes[idx..idx + klen].eq_ignore_ascii_case(kbytes) {
            continue;
        }
        let mut pos = idx + klen;
        // Skip optional closing quote around JSON key (`"password": "..."`).
        if pos < bytes.len() && matches!(bytes[pos], b'"' | b'\'') {
            pos += 1;
        }
        while pos < bytes.len() && bytes[pos] == b' ' {
            pos += 1;
        }
        if pos >= bytes.len() || !matches!(bytes[pos], b'=' | b':') {
            continue;
        }
        pos += 1;
        while pos < bytes.len() && bytes[pos] == b' ' {
            pos += 1;
        }
        if pos >= bytes.len() {
            continue;
        }
        if matches!(bytes[pos], b'"' | b'\'') {
            let q = bytes[pos];
            let val_start = pos + 1;
            if val_start < bytes.len() && bytes[val_start] != q {
                return Some((val_start, Some(q)));
            }
        } else if is_secret_value_byte(bytes[pos]) {
            return Some((pos, None));
        }
    }
    None
}

const fn is_secret_value_byte(b: u8) -> bool {
    b > 0x20 && b < 0x7f && !matches!(b, b',' | b';' | b'&' | b'"' | b'\'' | b')' | b']' | b'}')
}

fn consume_secret_value(bytes: &[u8], mut pos: usize) -> usize {
    while pos < bytes.len() && is_secret_value_byte(bytes[pos]) {
        pos += 1;
    }
    pos
}

fn consume_quoted_or_bare(bytes: &[u8], mut pos: usize, quote: Option<u8>) -> usize {
    if let Some(q) = quote {
        while pos < bytes.len() {
            if bytes[pos] == b'\\' && pos + 1 < bytes.len() {
                pos += 2;
                continue;
            }
            if bytes[pos] == q {
                break;
            }
            pos += 1;
        }
        pos
    } else {
        consume_secret_value(bytes, pos)
    }
}

/// Scrubs `userinfo@` credentials and sensitive query-parameter values from a URL.
///
/// Reuses [`crate::log::redact_query_secrets`] for full query-key + PII coverage while
/// preserving scheme, host (including IPv6 brackets), port, path, and fragment.
#[must_use]
pub fn redact_url(input: &str) -> String {
    let Some(scheme_pos) = input.find("://") else {
        return String::from(input);
    };
    let after_scheme = scheme_pos + 3;
    let tail = &input[after_scheme..];
    let auth_end = tail.find(['/', '?', '#']).unwrap_or(tail.len());
    let authority = &tail[..auth_end];
    let rest = &tail[auth_end..];

    let mut out = String::with_capacity(input.len());
    out.push_str(&input[..after_scheme]);
    if let Some(at_pos) = authority.rfind('@') {
        out.push_str(PII_REDACTION);
        out.push('@');
        out.push_str(&authority[at_pos + 1..]);
    } else {
        out.push_str(authority);
    }
    out.push_str(&crate::log::redact_query_secrets(rest));
    out
}

#[cfg(test)]
mod tests {
    use super::{redact_secrets, redact_url};

    #[test]
    fn redacts_basic_bearer_compound_quoted_json_and_handles_multibyte_utf8() {
        let input = r#"auth=ok Basic dXNlcjpwYXNz db_password="hunter2" x-api-key='sk_live_abc123' {"access_token": "tok_999"} status=200"#;
        let scrubbed = redact_secrets(input);
        assert!(!scrubbed.contains("dXNlcjpwYXNz"), "basic redacted: {scrubbed}");
        assert!(!scrubbed.contains("hunter2"), "db_password redacted: {scrubbed}");
        assert!(!scrubbed.contains("sk_live_abc123"), "x-api-key redacted: {scrubbed}");
        assert!(!scrubbed.contains("tok_999"), "JSON access_token redacted: {scrubbed}");
        assert!(scrubbed.contains("status=200"), "normal field kept: {scrubbed}");

        // Regression: multi-byte UTF-8 straddling 5..13 byte offsets must never panic.
        let utf8 = "abééé café 🚀 password=secret_val";
        let utf8_out = redact_secrets(utf8);
        assert!(!utf8_out.contains("secret_val"), "utf8 secret redacted: {utf8_out}");
        assert!(utf8_out.contains("café"), "utf8 preserved: {utf8_out}");
    }

    #[test]
    fn redacts_url_userinfo_and_sensitive_query_params_including_ipv6() {
        let url = "https://admin:s3cr3t@[::1]:8443/v1/items?page=2&access_token=abc&sig=xyz#top";
        let scrubbed = redact_url(url);
        assert!(!scrubbed.contains("admin:s3cr3t"));
        assert!(!scrubbed.contains("abc"));
        assert!(!scrubbed.contains("xyz"));
        assert!(scrubbed.contains("[::1]:8443/v1/items?page=2&access_token=[REDACTED]&sig=[REDACTED]#top"), "{scrubbed}");

        let path_at = "https://example.test/users/a@b?ok=1";
        assert_eq!(redact_url(path_at), path_at);
    }
}
