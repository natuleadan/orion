//! Bounded `.env` configuration parser (`#![no_std]` + `alloc`).

use alloc::string::String;
use alloc::vec::Vec;

use crate::error::CodecError;

/// Size and entry ceilings for [`parse_dotenv`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DotEnvLimits {
    /// Maximum raw input size in bytes.
    pub max_bytes: usize,
    /// Maximum key-value entries permitted.
    pub max_entries: usize,
}

impl Default for DotEnvLimits {
    fn default() -> Self {
        Self {
            max_bytes: 256 * 1024,
            max_entries: 1_024,
        }
    }
}

/// Single parsed `.env` entry with its 1-based source line number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DotEnvEntry {
    /// Environment variable key.
    pub key: String,
    /// Unescaped value.
    pub value: String,
    /// 1-based line number in the `.env` source.
    pub line: usize,
}

/// Parses a `.env` document into ordered [`DotEnvEntry`] records under `limits`.
///
/// Supports blank lines, `#` comments, optional leading `export `, unquoted values
/// (stripping trailing inline `#` comments), single-quoted literal values, and
/// double-quoted values with `\n`, `\r`, `\t`, `\"`, and `\\` escapes.
///
/// # Errors
///
/// Returns [`CodecError::SizeLimitExceeded`] or [`CodecError::InvalidToml`] on
/// malformed lines, invalid keys, or unterminated quotes.
pub fn parse_dotenv(input: &str, limits: &DotEnvLimits) -> Result<Vec<DotEnvEntry>, CodecError> {
    if input.len() > limits.max_bytes {
        return Err(CodecError::SizeLimitExceeded);
    }
    let mut entries = Vec::new();
    for (idx, raw_line) in input.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if entries.len() >= limits.max_entries {
            return Err(CodecError::SizeLimitExceeded);
        }
        let body = trimmed
            .strip_prefix("export ")
            .map_or(trimmed, str::trim_start);
        let Some((raw_key, raw_val)) = body.split_once('=') else {
            return Err(CodecError::InvalidToml);
        };
        let key = raw_key.trim();
        if !is_valid_env_key(key) {
            return Err(CodecError::InvalidToml);
        }
        let value = parse_env_value(raw_val.trim())?;
        entries.push(DotEnvEntry {
            key: String::from(key),
            value,
            line: line_no,
        });
    }
    Ok(entries)
}

fn is_valid_env_key(key: &str) -> bool {
    let mut bytes = key.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn parse_env_value(raw: &str) -> Result<String, CodecError> {
    if let Some(rest) = raw.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = rest.chars();
        while let Some(ch) = chars.next() {
            match ch {
                '"' => {
                    let tail = chars.as_str().trim();
                    if !tail.is_empty() && !tail.starts_with('#') {
                        return Err(CodecError::InvalidToml);
                    }
                    return Ok(out);
                }
                '\\' => match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    _ => return Err(CodecError::InvalidToml),
                },
                other => out.push(other),
            }
        }
        return Err(CodecError::InvalidToml);
    }
    if let Some(rest) = raw.strip_prefix('\'') {
        let Some(end) = rest.find('\'') else {
            return Err(CodecError::InvalidToml);
        };
        let tail = rest[end + 1..].trim();
        if !tail.is_empty() && !tail.starts_with('#') {
            return Err(CodecError::InvalidToml);
        }
        return Ok(String::from(&rest[..end]));
    }
    let unquoted = strip_inline_comment(raw);
    Ok(String::from(unquoted))
}

fn strip_inline_comment(raw: &str) -> &str {
    let bytes = raw.as_bytes();
    for idx in 1..bytes.len() {
        if bytes[idx] == b'#' && matches!(bytes[idx - 1], b' ' | b'\t') {
            return raw[..idx].trim_end();
        }
    }
    raw
}

#[cfg(test)]
mod tests {
    use super::{DotEnvLimits, parse_dotenv};

    #[test]
    fn parses_dotenv_exports_quotes_escapes_and_comments() {
        let src = "\
# comment
export APP_HOST=127.0.0.1 # inline comment
APP_MSG=\"hello\\nworld\"
APP_LIT='raw\\nval'
";
        let entries = parse_dotenv(src, &DotEnvLimits::default()).expect("dotenv");
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].key, "APP_HOST");
        assert_eq!(entries[0].value, "127.0.0.1");
        assert_eq!(entries[0].line, 2);
        assert_eq!(entries[1].value, "hello\nworld");
        assert_eq!(entries[2].value, "raw\\nval");
    }
}
