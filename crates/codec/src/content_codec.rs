//! Media-type codec registry built on plain `DomainError`-returning functions.

#[cfg(feature = "json")]
use alloc::format;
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
    /// Pre-encoded binary payload (passed through by binary codecs).
    Binary(Vec<u8>),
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

/// Neutralizes formula-injection prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`).
#[must_use]
pub fn sanitize_csv_cell(cell: &str) -> String {
    if cell.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        let mut out = String::with_capacity(cell.len() + 1);
        out.push('\'');
        out.push_str(cell);
        out
    } else {
        String::from(cell)
    }
}

fn encode_csv_cell(cell: &str) -> String {
    let safe = sanitize_csv_cell(cell);
    if safe.contains([',', '"', '\n', '\r']) {
        let mut out = String::with_capacity(safe.len() + 2);
        out.push('"');
        for ch in safe.chars() {
            if ch == '"' {
                out.push_str("\"\"");
            } else {
                out.push(ch);
            }
        }
        out.push('"');
        out
    } else {
        safe
    }
}

fn encode_text(value: &CodecValue) -> Vec<u8> {
    match value {
        CodecValue::Json(text) | CodecValue::Sse(text) => text.as_bytes().to_vec(),
        CodecValue::Binary(_) => Vec::new(),
        CodecValue::Ndjson(lines) => lines.join("\n").into_bytes(),
        CodecValue::Csv(rows) => rows
            .iter()
            .map(|row| {
                row.iter()
                    .map(|cell| encode_csv_cell(cell))
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .collect::<Vec<_>>()
            .join("\n")
            .into_bytes(),
    }
}

fn parse_csv_records(text: &str) -> Result<Vec<Vec<String>>, DomainError> {
    if text.is_empty() {
        return Ok(Vec::new());
    }
    let bytes = text.as_bytes();
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut i = 0;
    while i <= bytes.len() {
        let mut cell = String::new();
        if bytes.get(i) == Some(&b'"') {
            i += 1;
            let mut closed = false;
            while i < bytes.len() {
                let b = bytes[i];
                if b == b'"' {
                    if bytes.get(i + 1) == Some(&b'"') {
                        cell.push('"');
                        i += 2;
                        continue;
                    }
                    closed = true;
                    i += 1;
                    break;
                }
                let ch = text[i..].chars().next().ok_or_else(|| {
                    DomainError::new(orion_contracts::ErrorKind::InvalidInput, "CODEC_UTF8", "invalid utf-8")
                })?;
                cell.push(ch);
                i += ch.len_utf8();
            }
            if !closed {
                return Err(DomainError::new(
                    orion_contracts::ErrorKind::InvalidInput,
                    "CODEC_CSV_UNCLOSED_QUOTE",
                    "unclosed quoted csv field",
                ));
            }
        } else {
            while i < bytes.len() && !matches!(bytes[i], b',' | b'\n' | b'\r') {
                let ch = text[i..].chars().next().ok_or_else(|| {
                    DomainError::new(orion_contracts::ErrorKind::InvalidInput, "CODEC_UTF8", "invalid utf-8")
                })?;
                cell.push(ch);
                i += ch.len_utf8();
            }
        }
        row.push(cell);
        match bytes.get(i) {
            Some(&b',') => {
                i += 1;
                if i == bytes.len() {
                    row.push(String::new());
                    rows.push(row);
                    break;
                }
            }
            Some(&b'\r') => {
                i += 1;
                if bytes.get(i) == Some(&b'\n') {
                    i += 1;
                }
                rows.push(core::mem::take(&mut row));
                if i == bytes.len() {
                    break;
                }
            }
            Some(&b'\n') => {
                i += 1;
                rows.push(core::mem::take(&mut row));
                if i == bytes.len() {
                    break;
                }
            }
            None => {
                rows.push(row);
                break;
            }
            Some(_) => {
                return Err(DomainError::new(
                    orion_contracts::ErrorKind::InvalidInput,
                    "CODEC_CSV_INVALID",
                    "unexpected trailing characters after quoted csv field",
                ));
            }
        }
    }
    Ok(rows)
}

fn decode_csv(bytes: &[u8]) -> Result<CodecValue, DomainError> {
    let text = String::from_utf8(bytes.to_vec())
        .map_err(|_err| DomainError::new(orion_contracts::ErrorKind::InvalidInput, "CODEC_UTF8", "invalid utf-8"))?;
    Ok(CodecValue::Csv(parse_csv_records(&text)?))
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

#[cfg(feature = "json")]
fn decode_cbor(bytes: &[u8]) -> Result<CodecValue, DomainError> {
    let value = crate::decode_cbor(bytes).map_err(|e| {
        DomainError::with_owned_message(
            orion_contracts::ErrorKind::InvalidInput,
            "CODEC_CBOR_INVALID",
            format!("invalid cbor payload: {e}"),
        )
    })?;
    let text = crate::to_json_string(&value).map_err(|_e| {
        DomainError::new(orion_contracts::ErrorKind::InvalidInput, "CODEC_CBOR_INVALID", "decoded value is not JSON-serializable")
    })?;
    Ok(CodecValue::Json(text))
}

#[cfg(feature = "json")]
fn encode_cbor(value: &CodecValue) -> Vec<u8> {
    match value {
        CodecValue::Binary(bytes) => bytes.clone(),
        CodecValue::Json(text) => crate::parse_json(text).and_then(|value| crate::encode_cbor(&value)).unwrap_or_default(),
        _ => Vec::new(),
    }
}

#[cfg(feature = "json")]
fn decode_msgpack(bytes: &[u8]) -> Result<CodecValue, DomainError> {
    let value = crate::decode_msgpack(bytes).map_err(|e| {
        DomainError::with_owned_message(
            orion_contracts::ErrorKind::InvalidInput,
            "CODEC_MSGPACK_INVALID",
            format!("invalid msgpack payload: {e}"),
        )
    })?;
    let text = crate::to_json_string(&value).map_err(|_e| {
        DomainError::new(orion_contracts::ErrorKind::InvalidInput, "CODEC_MSGPACK_INVALID", "decoded value is not JSON-serializable")
    })?;
    Ok(CodecValue::Json(text))
}

#[cfg(feature = "json")]
fn encode_msgpack(value: &CodecValue) -> Vec<u8> {
    match value {
        CodecValue::Binary(bytes) => bytes.clone(),
        CodecValue::Json(text) => crate::parse_json(text).and_then(|value| crate::encode_msgpack(&value)).unwrap_or_default(),
        _ => Vec::new(),
    }
}

#[cfg(feature = "json")]
fn decode_xml(bytes: &[u8]) -> Result<CodecValue, DomainError> {
    let value = crate::decode_xml(bytes).map_err(|e| {
        DomainError::with_owned_message(
            orion_contracts::ErrorKind::InvalidInput,
            "CODEC_XML_INVALID",
            format!("invalid xml payload: {e}"),
        )
    })?;
    let text = crate::to_json_string(&value).map_err(|_e| {
        DomainError::new(orion_contracts::ErrorKind::InvalidInput, "CODEC_XML_INVALID", "decoded value is not JSON-serializable")
    })?;
    Ok(CodecValue::Json(text))
}

#[cfg(feature = "json")]
fn encode_xml(value: &CodecValue) -> Vec<u8> {
    match value {
        CodecValue::Binary(bytes) => bytes.clone(),
        CodecValue::Json(text) => crate::parse_json(text)
            .and_then(|value| crate::encode_xml(&value))
            .map(String::into_bytes)
            .unwrap_or_default(),
        _ => Vec::new(),
    }
}

#[expect(clippy::manual_ignore_case_cmp, reason = "const context cannot call eq_ignore_ascii_case")]
const fn media_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a.as_bytes()[i].to_ascii_lowercase() != b.as_bytes()[i].to_ascii_lowercase() {
            return false;
        }
        i += 1;
    }
    true
}

fn normalize_media(media_type: &str) -> &str {
    let head = media_type.split(';').next().unwrap_or(media_type);
    head.trim()
}

const ENTRIES: [(&str, DecodeFn, EncodeFn); 4] = [
    ("application/json", decode_text, encode_text),
    ("text/csv", decode_csv, encode_text),
    ("application/x-ndjson", decode_ndjson, encode_text),
    ("text/event-stream", decode_sse, encode_text),
];

#[cfg(feature = "json")]
const BINARY_ENTRIES: [(&str, DecodeFn, EncodeFn); 5] = [
    ("application/cbor", decode_cbor, encode_cbor),
    ("application/msgpack", decode_msgpack, encode_msgpack),
    ("application/vnd.msgpack", decode_msgpack, encode_msgpack),
    ("application/xml", decode_xml, encode_xml),
    ("text/xml", decode_xml, encode_xml),
];

/// Normalizes a lookup media type (parameters stripped, case-insensitive
/// exact match against registered names).
#[must_use]
pub fn select(media_type: &str) -> Option<CodecEntry> {
    let media_type = normalize_media(media_type);
    let mut index = 0;
    while index < ENTRIES.len() {
        let (name, decode, encode) = ENTRIES[index];
        if media_eq(name, media_type) {
            return Some(CodecEntry {
                media_type: name,
                decode,
                encode,
            });
        }
        index += 1;
    }
    #[cfg(feature = "json")]
    {
        let mut index = 0;
        while index < BINARY_ENTRIES.len() {
            let (name, decode, encode) = BINARY_ENTRIES[index];
            if media_eq(name, media_type) {
                return Some(CodecEntry {
                    media_type: name,
                    decode,
                    encode,
                });
            }
            index += 1;
        }
    }
    None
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
        assert!(select("application/xml").is_some());
        assert!(select("application/cbor").is_some());
        assert!(select("application/msgpack").is_some());
    }

    #[test]
    fn csv_codec_sanitizes_formula_prefixes_and_quotes_delimiters() {
        let csv = select("text/csv").expect("csv codec");
        let encoded = (csv.encode)(&CodecValue::Csv(alloc::vec![
            alloc::vec![String::from("=CMD()"), String::from("+1"), String::from("-2"), String::from("@SUM")],
            alloc::vec![String::from("\t=1"), String::from("\r=1"), String::from("a, \"b\""), String::from("safe")],
        ]));
        let text = String::from_utf8(encoded.clone()).expect("utf8");
        assert_eq!(text, "'=CMD(),'+1,'-2,'@SUM\n'\t=1,\"'\r=1\",\"a, \"\"b\"\"\",safe");
        let decoded = (csv.decode)(&encoded).expect("rfc 4180 roundtrip");
        assert_eq!(
            decoded,
            CodecValue::Csv(alloc::vec![
                alloc::vec![String::from("'=CMD()"), String::from("'+1"), String::from("'-2"), String::from("'@SUM")],
                alloc::vec![String::from("'\t=1"), String::from("'\r=1"), String::from("a, \"b\""), String::from("safe")],
            ])
        );
        assert!((csv.decode)(b"\"unclosed").is_err(), "unclosed quote must error");
    }
}

#[cfg(all(test, feature = "json"))]
mod binary_registry_tests {
    use alloc::string::String;

    use super::{CodecValue, select};

    #[test]
    fn binary_entries_roundtrip_through_the_registry() {
        for media in ["application/cbor", "application/msgpack", "application/vnd.msgpack"] {
            let entry = select(media).expect("binary codec registered");
            let json = CodecValue::Json(String::from("{\"a\":1}"));
            let encoded = (entry.encode)(&json);
            assert!(!encoded.is_empty(), "{media} encodes");
            let decoded = (entry.decode)(&encoded).expect("decode");
            assert_eq!(decoded, CodecValue::Json(String::from("{\"a\":1}")), "{media} roundtrips");
        }
        let xml_entry = select("application/xml").expect("xml codec registered");
        let encoded = (xml_entry.encode)(&CodecValue::Json(String::from("{\"a\":1}")));
        assert_eq!(encoded, b"<a>1</a>");
        let decoded = (xml_entry.decode)(b"<a>1</a>").expect("xml decode");
        assert_eq!(decoded, CodecValue::Json(String::from("{\"a\":\"1\"}")), "xml leaves are strings");
        assert!(select("application/octet-stream").is_none());
    }
}
