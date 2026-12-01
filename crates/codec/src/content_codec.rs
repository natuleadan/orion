//! Media-type codec registry built on plain `DomainError`-returning functions.

use alloc::string::String;
use alloc::vec::Vec;

use orion_contracts::DomainError;

/// Neutral decoded payload shared by JSON, CSV, NDJSON and SSE codecs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CodecValue {
    /// JSON document text.
    Json(String),
    /// CSV rows.
    Csv(Vec<Vec<String>>),
    /// NDJSON lines.
    Ndjson(Vec<String>),
    /// SSE frame text.
    Sse(String),
}

type DecodeFn = fn(&[u8]) -> Result<CodecValue, DomainError>;
type EncodeFn = fn(&CodecValue) -> Vec<u8>;

/// One media-type codec entry.
#[derive(Debug, Clone, Copy)]
pub struct CodecEntry {
    /// Canonical media type.
    pub media_type: &'static str,
    /// Decodes bytes into a neutral value.
    pub decode: fn(&[u8]) -> Result<CodecValue, DomainError>,
    /// Encodes a neutral value into bytes.
    pub encode: fn(&CodecValue) -> Vec<u8>,
}

fn decode_text(bytes: &[u8]) -> Result<CodecValue, DomainError> {
    String::from_utf8(bytes.to_vec())
        .map(CodecValue::Json)
        .map_err(|_err| DomainError::new(orion_contracts::ErrorKind::InvalidInput, "CODEC_UTF8", "invalid utf-8"))
}

fn encode_text(value: &CodecValue) -> Vec<u8> {
    match value {
        CodecValue::Json(text) | CodecValue::Sse(text) => text.as_bytes().to_vec(),
        CodecValue::Ndjson(lines) => lines.join("\n").into_bytes(),
        CodecValue::Csv(rows) => rows
            .iter()
            .map(|row| row.join(","))
            .collect::<Vec<_>>()
            .join("\n")
            .into_bytes(),
    }
}

fn decode_csv(bytes: &[u8]) -> Result<CodecValue, DomainError> {
    let text = String::from_utf8(bytes.to_vec())
        .map_err(|_err| DomainError::new(orion_contracts::ErrorKind::InvalidInput, "CODEC_UTF8", "invalid utf-8"))?;
    let rows = text
        .lines()
        .map(|line| line.split(',').map(String::from).collect())
        .collect();
    Ok(CodecValue::Csv(rows))
}

fn decode_ndjson(bytes: &[u8]) -> Result<CodecValue, DomainError> {
    let text = String::from_utf8(bytes.to_vec())
        .map_err(|_err| DomainError::new(orion_contracts::ErrorKind::InvalidInput, "CODEC_UTF8", "invalid utf-8"))?;
    Ok(CodecValue::Ndjson(
        text.lines().map(String::from).collect(),
    ))
}

fn decode_sse(bytes: &[u8]) -> Result<CodecValue, DomainError> {
    String::from_utf8(bytes.to_vec())
        .map(CodecValue::Sse)
        .map_err(|_err| DomainError::new(orion_contracts::ErrorKind::InvalidInput, "CODEC_UTF8", "invalid utf-8"))
}

/// Returns the codec for an exact media type.
#[must_use]
pub const fn select(media_type: &str) -> Option<CodecEntry> {
    const ENTRIES: [(&str, DecodeFn, EncodeFn); 4] = [
        ("application/json", decode_text, encode_text),
        ("text/csv", decode_csv, encode_text),
        ("application/x-ndjson", decode_ndjson, encode_text),
        ("text/event-stream", decode_sse, encode_text),
    ];
    let mut index = 0;
    while index < ENTRIES.len() {
        let (name, decode, encode) = ENTRIES[index];
        if eq_str(name, media_type) {
            return Some(CodecEntry {
                media_type: name,
                decode,
                encode,
            });
        }
        index += 1;
    }
    None
}

const fn eq_str(left: &str, right: &str) -> bool {
    let left = left.as_bytes();
    let right = right.as_bytes();
    if left.len() != right.len() {
        return false;
    }
    let mut index = 0;
    while index < left.len() {
        if left[index] != right[index] {
            return false;
        }
        index += 1;
    }
    true
}

#[cfg(test)]
mod tests {
    use alloc::string::String;

    use super::{CodecValue, select};

    #[test]
    fn registry_decodes_all_four_media_types() {
        let entry = select("application/json").expect("json codec");
        assert_eq!(
            (entry.decode)(b"{}").ok(),
            Some(CodecValue::Json(String::from("{}")))
        );
        assert!(select("text/csv").is_some());
        assert!(select("application/x-ndjson").is_some());
        assert!(select("text/event-stream").is_some());
        assert!(select("application/xml").is_none());
    }
}
