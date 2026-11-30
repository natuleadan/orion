//! Strict `#![no_std]` RFC 8259 JSON parser, serializer, and `NdjsonDecoder`.
use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;
use crate::error::CodecError;
/// JSON value AST.
#[derive(Debug, Clone, PartialEq)]
#[expect(clippy::exhaustive_enums, reason = "closed RFC 8259 JSON value set")]
pub enum JsonValue {
 /// JSON `null`.
    Null,
 /// JSON boolean.
    Bool(bool),
 /// Signed 64-bit integer.
    Integer(i64),
 /// Finite IEEE-754 float.
    Float(f64),
 /// UTF-8 string.
    String(String),
 /// Ordered JSON array.
    Array(Vec<Self>),
 /// Sorted JSON object.
    Object(BTreeMap<String, Self>),
}
/// Resource and strictness limits for JSON parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JsonLimits {
 /// Maximum nesting depth for arrays/objects.
    pub max_depth: usize,
 /// Maximum input byte length.
    pub max_bytes: usize,
 /// Reject duplicate keys in objects.
    pub reject_duplicate_keys: bool,
}
impl Default for JsonLimits {
    fn default() -> Self {
        Self {
            max_depth: 64,
            max_bytes: 1_048_576,
            reject_duplicate_keys: true,
        }
    }
}
/// Parses a strict RFC 8259 JSON payload using default [`JsonLimits`].
///
/// # Errors
///
/// Returns [`CodecError`] on syntax errors, duplicate keys, broken surrogates,
/// non-finite floats, or limit violations.
pub fn parse_json(input: &str) -> Result<JsonValue, CodecError> {
    parse_json_with_limits(input, JsonLimits::default())
}
/// Parses a strict RFC 8259 JSON payload with explicit [`JsonLimits`].
///
/// # Errors
///
/// Returns [`CodecError`] on syntax errors, duplicate keys, broken surrogates,
/// non-finite floats, or limit violations.
pub fn parse_json_with_limits(input: &str, limits: JsonLimits) -> Result<JsonValue, CodecError> {
    if input.len() > limits.max_bytes {
        return Err(CodecError::SizeLimitExceeded);
    }
    let mut parser = JsonParser {
        bytes: input.as_bytes(),
        pos: 0,
        limits,
    };
    parser.skip_ws();
    if parser.pos >= parser.bytes.len() {
        return Err(CodecError::InvalidJson);
    }
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(CodecError::InvalidJson);
    }
    Ok(value)
}
/// Serializes a [`JsonValue`] into compact RFC 8259 JSON text.
///
/// # Errors
///
/// Returns [`CodecError::NonFiniteNumber`] if a float is `NaN` or infinite.
pub fn to_json_string(value: &JsonValue) -> Result<String, CodecError> {
    let mut out = String::new();
    write_json_value(value, &mut out)?;
    Ok(out)
}
fn write_json_value(value: &JsonValue, out: &mut String) -> Result<(), CodecError> {
    match value {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(true) => out.push_str("true"),
        JsonValue::Bool(false) => out.push_str("false"),
        JsonValue::Integer(n) => out.push_str(&n.to_string()),
        JsonValue::Float(f) => {
            if !f.is_finite() {
                return Err(CodecError::NonFiniteNumber);
            }
            let _ = write!(out, "{f}");
        }
        JsonValue::String(s) => write_escaped_string(s, out),
        JsonValue::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_json_value(item, out)?;
            }
            out.push(']');
        }
        JsonValue::Object(map) => {
            out.push('{');
            for (idx, (k, v)) in map.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_escaped_string(k, out);
                out.push(':');
                write_json_value(v, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}
fn write_escaped_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let code = u32::from(c);
                let _ = write!(out, "\\u{code:04x}");
            }
            c => out.push(c),
        }
    }
    out.push('"');
}
struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    limits: JsonLimits,
}
impl JsonParser<'_> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n') {
            self.pos += 1;
        }
    }
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }
    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, CodecError> {
        if depth > self.limits.max_depth {
            return Err(CodecError::SizeLimitExceeded);
        }
        self.skip_ws();
        match self.peek() {
            Some(b'n') => self.parse_literal(b"null", JsonValue::Null),
            Some(b't') => self.parse_literal(b"true", JsonValue::Bool(true)),
            Some(b'f') => self.parse_literal(b"false", JsonValue::Bool(false)),
            Some(b'"') => self.parse_string().map(JsonValue::String),
            Some(b'[') => self.parse_array(depth),
            Some(b'{') => self.parse_object(depth),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            _ => Err(CodecError::InvalidJson),
        }
    }
    fn parse_literal(&mut self, expected: &[u8], val: JsonValue) -> Result<JsonValue, CodecError> {
        if self.bytes[self.pos..].starts_with(expected) {
            self.pos += expected.len();
            Ok(val)
        } else {
            Err(CodecError::InvalidJson)
        }
    }
    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, CodecError> {
        self.pos += 1;
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth + 1)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(CodecError::InvalidJson),
            }
        }
    }
    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, CodecError> {
        self.pos += 1;
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(CodecError::InvalidJson);
            }
            let key = self.parse_string()?;
            if self.limits.reject_duplicate_keys && map.contains_key(&key) {
                return Err(CodecError::DuplicateKey);
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(CodecError::InvalidJson);
            }
            self.pos += 1;
            let val = self.parse_value(depth + 1)?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => return Err(CodecError::InvalidJson),
            }
        }
    }
    fn parse_string(&mut self) -> Result<String, CodecError> {
        self.pos += 1;
        let mut out = String::new();
        while let Some(b) = self.peek() {
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self.peek().ok_or(CodecError::InvalidJson)?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0c'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => out.push(self.parse_unicode_escape()?),
                        _ => return Err(CodecError::InvalidJson),
                    }
                }
                0x00..=0x1f => return Err(CodecError::InvalidJson),
                _ => {
                    let rest = core::str::from_utf8(&self.bytes[self.pos..])
                        .map_err(|_utf| CodecError::InvalidUtf8)?;
                    let ch = rest.chars().next().ok_or(CodecError::InvalidJson)?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(CodecError::InvalidJson)
    }
    fn parse_unicode_escape(&mut self) -> Result<char, CodecError> {
        let code = self.read_hex4()?;
        if (0xd800..=0xdbff).contains(&code) {
            if !self.bytes[self.pos..].starts_with(b"\\u") {
                return Err(CodecError::InvalidJson);
            }
            self.pos += 2;
            let low = self.read_hex4()?;
            if !(0xdc00..=0xdfff).contains(&low) {
                return Err(CodecError::InvalidJson);
            }
            let combined = 0x1_0000_u32
                + ((u32::from(code) - 0xd800) << 10)
                + (u32::from(low) - 0xdc00);
            return char::from_u32(combined).ok_or(CodecError::InvalidJson);
        }
        if (0xdc00..=0xdfff).contains(&code) {
            return Err(CodecError::InvalidJson);
        }
        char::from_u32(u32::from(code)).ok_or(CodecError::InvalidJson)
    }
    fn read_hex4(&mut self) -> Result<u16, CodecError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(CodecError::InvalidJson);
        }
        let hex = core::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_utf| CodecError::InvalidUtf8)?;
        self.pos += 4;
        u16::from_str_radix(hex, 16).map_err(|_rad| CodecError::InvalidJson)
    }
    fn parse_number(&mut self) -> Result<JsonValue, CodecError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(CodecError::InvalidJson);
                }
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(CodecError::InvalidJson),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(CodecError::InvalidJson);
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(CodecError::InvalidJson);
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let slice = core::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_utf| CodecError::InvalidUtf8)?;
        if is_float {
            let f: f64 = slice.parse().map_err(|_err| CodecError::InvalidJson)?;
            if !f.is_finite() {
                return Err(CodecError::NonFiniteNumber);
            }
            Ok(JsonValue::Float(f))
        } else if let Ok(n) = slice.parse::<i64>() {
            Ok(JsonValue::Integer(n))
        } else {
            let f: f64 = slice.parse().map_err(|_err| CodecError::InvalidJson)?;
            if !f.is_finite() {
                return Err(CodecError::NonFiniteNumber);
            }
            Ok(JsonValue::Float(f))
        }
    }
}
/// Streaming Newline-Delimited JSON (NDJSON) decoder with bounded line buffering.
#[derive(Debug, Clone)]
pub struct NdjsonDecoder {
    buf: Vec<u8>,
    limits: JsonLimits,
}
impl NdjsonDecoder {
 /// Creates a new [`NdjsonDecoder`] with [`JsonLimits`].
    pub const fn new(limits: JsonLimits) -> Self {
        Self {
            buf: Vec::new(),
            limits,
        }
    }
 /// Feeds incoming bytes and parses any complete newline-terminated JSON objects.
 ///
 /// # Errors
 ///
 /// Returns [`CodecError`] on line limit overflow or malformed JSON lines.
    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<JsonValue>, CodecError> {
        if self.buf.len().saturating_add(chunk.len()) > self.limits.max_bytes {
            self.buf.clear();
            return Err(CodecError::SizeLimitExceeded);
        }
        self.buf.extend_from_slice(chunk);
        let mut out = Vec::new();
        while let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
            let line_bytes: Vec<u8> = self.buf.drain(..=pos).collect();
            let trimmed = line_bytes
                .strip_suffix(b"\n")
                .unwrap_or(&line_bytes)
                .strip_suffix(b"\r")
                .unwrap_or(&line_bytes[..line_bytes.len().saturating_sub(1)]);
            if trimmed.iter().all(|b| matches!(b, b' ' | b'\t')) {
                continue;
            }
            let s = core::str::from_utf8(trimmed).map_err(|_utf| CodecError::InvalidUtf8)?;
            out.push(parse_json_with_limits(s, self.limits)?);
        }
        Ok(out)
    }
 /// Flushes any remaining trailing JSON line at EOF.
 ///
 /// # Errors
 ///
 /// Returns [`CodecError`] if the trailing bytes form invalid JSON.
    pub fn finish(&mut self) -> Result<Option<JsonValue>, CodecError> {
        if self.buf.is_empty() {
            return Ok(None);
        }
        let line = core::mem::take(&mut self.buf);
        let s = core::str::from_utf8(&line).map_err(|_utf| CodecError::InvalidUtf8)?;
        if s.trim().is_empty() {
            return Ok(None);
        }
        parse_json_with_limits(s, self.limits).map(Some)
    }
}
/// Fuzz-target entry helper for `fuzz_json_parser`.
pub fn fuzz_parse_json(data: &[u8]) {
    if let Ok(s) = core::str::from_utf8(data) {
        let _ = parse_json_with_limits(
            s,
            JsonLimits {
                max_depth: 32,
                max_bytes: 65_536,
                reject_duplicate_keys: true,
            },
        );
    }
    let mut ndjson = NdjsonDecoder::new(JsonLimits::default());
    let _ = ndjson.push(data);
    let _ = ndjson.finish();
}
/// Rejects object fields outside `allowed` (`UnknownFieldsPolicy::Reject`).
///
/// # Errors
///
/// Returns [`CodecError::InvalidJson`] when an unknown field is present.
pub fn reject_unknown_fields(value: &JsonValue, allowed: &[&str]) -> Result<(), CodecError> {
    if let JsonValue::Object(fields) = value {
        for name in fields.keys() {
            if !allowed.iter().any(|expected| *expected == name) {
                return Err(CodecError::InvalidJson);
            }
        }
    }
    Ok(())
}
#[cfg(test)]
mod unknown_fields_tests {
    use alloc::string::String;
    use super::{JsonValue, reject_unknown_fields};
    #[test]
    fn unknown_fields_are_rejected() {
        let mut fields = alloc::collections::BTreeMap::new();
        fields.insert(String::from("name"), JsonValue::Null);
        let value = JsonValue::Object(fields);
        assert!(reject_unknown_fields(&value, &["name"]).is_ok());
        assert!(reject_unknown_fields(&value, &["id"]).is_err());
    }
}
