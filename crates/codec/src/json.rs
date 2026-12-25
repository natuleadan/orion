//! Strict `#![no_std]` RFC 8259 JSON parser, serializer, and `NdjsonDecoder`.
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use crate::error::CodecError;
use crate::json_scan::{StringScanner, SwarStringScanner};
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
 /// Integer lexeme that does not fit `i64`, preserved verbatim (validated JSON number text).
    RawNumber(String),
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
    fn default() -> Self { Self { max_depth: 64, max_bytes: 1_048_576, reject_duplicate_keys: true } }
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
    parse_inner(input, limits, &SwarStringScanner).map_err(|(error, _offset)| error)
}

/// Parses a strict RFC 8259 JSON payload with a caller-provided string scanner.
///
/// The default entry points use [`SwarStringScanner`]; pass a custom
/// [`StringScanner`] to plug in an accelerated implementation (for example a
/// SIMD-backed one from an external crate) without changing parse semantics.
///
/// # Errors
///
/// Returns [`CodecError`] on syntax errors, duplicate keys, broken surrogates,
/// non-finite floats, or limit violations.
pub fn parse_json_with_scanner(input: &str, limits: JsonLimits, scanner: &dyn StringScanner) -> Result<JsonValue, CodecError> {
    parse_inner(input, limits, scanner).map_err(|(error, _offset)| error)
}

/// Parses a strict RFC 8259 JSON payload and reports the failure position.
///
/// # Errors
///
/// Returns [`JsonParseError`] carrying the underlying [`CodecError`] plus the
/// byte offset, line and column where the parser stopped.
pub fn parse_json_detailed(input: &str) -> Result<JsonValue, JsonParseError> {
    parse_json_with_limits_detailed(input, JsonLimits::default())
}

/// Parses with explicit [`JsonLimits`] and reports the failure position.
///
/// # Errors
///
/// Returns [`JsonParseError`] carrying the underlying [`CodecError`] plus the
/// byte offset, line and column where the parser stopped.
pub fn parse_json_with_limits_detailed(input: &str, limits: JsonLimits) -> Result<JsonValue, JsonParseError> {
    parse_json_with_limits_detailed_and_scanner(input, limits, &SwarStringScanner)
}

/// Parses with explicit [`JsonLimits`] and a caller-provided string scanner, reporting the failure position.
///
/// # Errors
///
/// Returns [`JsonParseError`] carrying the underlying [`CodecError`] plus the
/// byte offset, line and column where the parser stopped.
pub fn parse_json_with_limits_detailed_and_scanner(input: &str, limits: JsonLimits, scanner: &dyn StringScanner) -> Result<JsonValue, JsonParseError> {
    parse_inner(input, limits, scanner).map_err(|(error, offset)| JsonParseError::at(input, error, offset))
}

/// A [`CodecError`] located at a byte offset in the input (line/column are 1-based byte positions).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonParseError {
    kind: CodecError,
    offset: usize,
    line: usize,
    column: usize,
}
impl JsonParseError {
    fn at(input: &str, kind: CodecError, offset: usize) -> Self {
        let offset = offset.min(input.len());
        let prefix = &input.as_bytes()[..offset];
        let mut line = 1usize;
        for byte in prefix { if *byte == b'\n' { line += 1; } }
        let column = 1 + prefix.iter().rev().take_while(|&&byte| byte != b'\n').count();
        Self { kind, offset, line, column }
    }
    /// Returns the underlying codec error kind.
    #[must_use] pub const fn kind(&self) -> &CodecError { &self.kind }
    /// Returns the byte offset where the parser stopped.
    #[must_use] pub const fn offset(&self) -> usize { self.offset }
    /// Returns the 1-based line number of the failure offset.
    #[must_use] pub const fn line(&self) -> usize { self.line }
    /// Returns the 1-based byte column of the failure offset within its line.
    #[must_use] pub const fn column(&self) -> usize { self.column }
}
impl core::fmt::Display for JsonParseError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { write!(f, "{} at line {} column {}", self.kind, self.line, self.column) }
}
impl core::error::Error for JsonParseError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> { Some(&self.kind) }
}
fn parse_inner(input: &str, limits: JsonLimits, scanner: &dyn StringScanner) -> Result<JsonValue, (CodecError, usize)> {
    if input.len() > limits.max_bytes {
        return Err((CodecError::SizeLimitExceeded, limits.max_bytes.min(input.len())));
    }
    let mut parser = JsonParser { bytes: input.as_bytes(), pos: 0, limits, scanner };
    parser.skip_ws();
    if parser.pos >= parser.bytes.len() { return Err((CodecError::InvalidJson, parser.pos)); }
    let value = parser.parse_value(0).map_err(|error| (error, parser.pos))?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() { return Err((CodecError::InvalidJson, parser.pos)); }
    Ok(value)
}
/// Returns `true` when `lexeme` is a syntactically valid RFC 8259 number.
pub(crate) fn is_valid_number_lexeme(lexeme: &str) -> bool {
    let bytes = lexeme.as_bytes();
    let mut pos = 0usize;
    if bytes.get(pos) == Some(&b'-') { pos += 1; }
    match bytes.get(pos) {
        Some(b'0') => pos += 1,
        Some(b'1'..=b'9') => { pos += 1; while matches!(bytes.get(pos), Some(b'0'..=b'9')) { pos += 1; } }
        _ => return false,
    }
    if bytes.get(pos) == Some(&b'.') {
        pos += 1;
        if !matches!(bytes.get(pos), Some(b'0'..=b'9')) { return false; }
        while matches!(bytes.get(pos), Some(b'0'..=b'9')) { pos += 1; }
    }
    if matches!(bytes.get(pos), Some(b'e' | b'E')) {
        pos += 1;
        if matches!(bytes.get(pos), Some(b'+' | b'-')) { pos += 1; }
        if !matches!(bytes.get(pos), Some(b'0'..=b'9')) { return false; }
        while matches!(bytes.get(pos), Some(b'0'..=b'9')) { pos += 1; }
    }
    pos == bytes.len()
}
pub use crate::json_write::{to_json_string, to_json_string_pretty, to_json_string_pretty_with_indent, to_json_string_with_limits};
struct JsonParser<'a, 's> {
    bytes: &'a [u8],
    pos: usize,
    limits: JsonLimits,
    scanner: &'s dyn StringScanner,
}
impl JsonParser<'_, '_> {
    fn skip_ws(&mut self) {
        while self.pos + 8 <= self.bytes.len()
            && self.bytes[self.pos..self.pos + 8]
                .iter()
                .all(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
        {
            self.pos += 8;
        }
        while self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n') {
            self.pos += 1;
        }
    }
    fn skip_digits(&mut self) {
        while self.pos + 8 <= self.bytes.len()
            && self.bytes[self.pos..self.pos + 8].iter().all(u8::is_ascii_digit)
        {
            self.pos += 8;
        }
        while matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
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
    fn flush_segment(&self, out: &mut String, start: usize) -> Result<(), CodecError> {
        if start < self.pos { out.push_str(core::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_utf| CodecError::InvalidUtf8)?); }
        Ok(())
    }
    fn parse_string(&mut self) -> Result<String, CodecError> {
        self.pos += 1;
        let mut out = String::new();
        let mut segment_start = self.pos;
        loop {
            let Some(idx) = self.scanner.find_string_special(self.bytes, self.pos) else {
                return Err(CodecError::InvalidJson);
            };
            // A scanner violating its contract (index behind the cursor or
            // past the input) rejects as invalid instead of panicking.
            if idx < self.pos || self.bytes.get(idx).is_none() {
                return Err(CodecError::InvalidJson);
            }
            self.pos = idx;
            self.flush_segment(&mut out, segment_start)?;
            match self.bytes[idx] {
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
                    segment_start = self.pos;
                }
                _ => return Err(CodecError::InvalidJson),
            }
        }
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
                self.pos += 1;
                self.skip_digits();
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
            self.skip_digits();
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
            self.skip_digits();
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
            // Grammar-validated integer lexeme outside `i64`: keep it verbatim
            // instead of degrading to a lossy finite `f64` approximation.
            Ok(JsonValue::RawNumber(alloc::string::String::from(slice)))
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
    pub const fn new(limits: JsonLimits) -> Self { Self { buf: Vec::new(), limits } }
 /// Feeds incoming bytes and parses any complete newline-terminated JSON objects.
 ///
 /// # Errors
 ///
 /// Returns [`CodecError`] on line limit overflow or malformed JSON lines.
    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<JsonValue>, CodecError> {
        if self.buf.len().saturating_add(chunk.len()) > self.limits.max_bytes {
            self.buf.clear(); return Err(CodecError::SizeLimitExceeded);
        }
        self.buf.extend_from_slice(chunk);
        let mut out = Vec::new();
        while let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
            let line_bytes: Vec<u8> = self.buf.drain(..=pos).collect();
            let trimmed = line_bytes.strip_suffix(b"\n").unwrap_or(&line_bytes)
                .strip_suffix(b"\r").unwrap_or(&line_bytes[..line_bytes.len().saturating_sub(1)]);
            if trimmed.iter().all(|b| matches!(b, b' ' | b'\t')) { continue; }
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
        let _ = parse_json_with_limits(s, JsonLimits { max_depth: 32, max_bytes: 65_536, reject_duplicate_keys: true });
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
