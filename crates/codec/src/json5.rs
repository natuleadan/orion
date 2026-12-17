//! Bounded JSON5 loader producing [`JsonValue`] under [`JsonLimits`].
//!
//! Supported subset: comments, single- or double-quoted strings with JSON5
//! escapes (including `\xHH`, `\v`, `\0`, and line continuations), unquoted
//! identifier object keys, trailing commas, leading/trailing decimal points,
//! and hexadecimal integers. Non-finite results (`Infinity`, `NaN`, overflow)
//! are rejected so every loaded value stays serializable as strict JSON.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::error::CodecError;
use crate::json::{JsonLimits, JsonValue};

/// Parses a JSON5 payload using default [`JsonLimits`].
///
/// # Errors
///
/// Returns [`CodecError`] on syntax errors, duplicate keys, non-finite
/// numbers, or limit violations.
pub fn parse_json5(input: &str) -> Result<JsonValue, CodecError> {
    parse_json5_with_limits(input, JsonLimits::default())
}

/// Parses a JSON5 payload with explicit [`JsonLimits`].
///
/// # Errors
///
/// Returns [`CodecError`] on syntax errors, duplicate keys, non-finite
/// numbers, or limit violations.
pub fn parse_json5_with_limits(input: &str, limits: JsonLimits) -> Result<JsonValue, CodecError> {
    if input.len() > limits.max_bytes {
        return Err(CodecError::SizeLimitExceeded);
    }
    let mut parser = Json5Parser { bytes: input.as_bytes(), pos: 0, limits };
    parser.skip_ws_and_comments()?;
    if parser.pos >= parser.bytes.len() {
        return Err(CodecError::InvalidJson);
    }
    let value = parser.parse_value(0)?;
    parser.skip_ws_and_comments()?;
    if parser.pos != parser.bytes.len() {
        return Err(CodecError::InvalidJson);
    }
    Ok(value)
}

struct Json5Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    limits: JsonLimits,
}

impl Json5Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), CodecError> {
        loop {
            match self.peek() {
                Some(b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) => {
                    self.pos += 1;
                }
                Some(0xef) if self.bytes[self.pos..].starts_with(&[0xef, 0xbb, 0xbf]) => {
                    self.pos += 3;
                }
                Some(b'/') => match self.bytes.get(self.pos + 1) {
                    Some(b'/') => {
                        self.pos += 2;
                        while let Some(byte) = self.peek() {
                            if byte == b'\n' || byte == b'\r' {
                                break;
                            }
                            self.pos += 1;
                        }
                    }
                    Some(b'*') => {
                        self.pos += 2;
                        let mut closed = false;
                        while self.pos + 1 < self.bytes.len() {
                            if self.bytes[self.pos] == b'*' && self.bytes[self.pos + 1] == b'/' {
                                self.pos += 2;
                                closed = true;
                                break;
                            }
                            self.pos += 1;
                        }
                        if !closed {
                            return Err(CodecError::InvalidJson);
                        }
                    }
                    _ => return Ok(()),
                },
                _ => return Ok(()),
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, CodecError> {
        self.skip_ws_and_comments()?;
        if depth > self.limits.max_depth {
            return Err(CodecError::SizeLimitExceeded);
        }
        match self.peek() {
            Some(b'{') => self.parse_object(depth),
            Some(b'[') => self.parse_array(depth),
            Some(b'"' | b'\'') => Ok(JsonValue::String(self.parse_string()?)),
            Some(b't') => self.parse_literal(b"true", JsonValue::Bool(true)),
            Some(b'f') => self.parse_literal(b"false", JsonValue::Bool(false)),
            Some(b'n') => self.parse_literal(b"null", JsonValue::Null),
            Some(b'-' | b'+' | b'.' | b'I' | b'N' | b'0'..=b'9') => self.parse_number(),
            _ => Err(CodecError::InvalidJson),
        }
    }

    fn parse_literal(&mut self, literal: &[u8], value: JsonValue) -> Result<JsonValue, CodecError> {
        if self.bytes[self.pos..].starts_with(literal) {
            self.pos += literal.len();
            Ok(value)
        } else {
            Err(CodecError::InvalidJson)
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, CodecError> {
        self.pos += 1;
        let mut object = BTreeMap::new();
        self.skip_ws_and_comments()?;
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(object));
        }
        loop {
            self.skip_ws_and_comments()?;
            let key = match self.peek() {
                Some(b'"' | b'\'') => self.parse_string()?,
                Some(_) => self.parse_identifier()?,
                None => return Err(CodecError::InvalidJson),
            };
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b':') {
                return Err(CodecError::InvalidJson);
            }
            self.pos += 1;
            let value = self.parse_value(depth + 1)?;
            if self.limits.reject_duplicate_keys && object.contains_key(&key) {
                return Err(CodecError::DuplicateKey);
            }
            object.insert(key, value);
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws_and_comments()?;
                    if self.peek() == Some(b'}') {
                        self.pos += 1;
                        return Ok(JsonValue::Object(object));
                    }
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(object));
                }
                _ => return Err(CodecError::InvalidJson),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, CodecError> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws_and_comments()?;
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth + 1)?);
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws_and_comments()?;
                    if self.peek() == Some(b']') {
                        self.pos += 1;
                        return Ok(JsonValue::Array(items));
                    }
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(CodecError::InvalidJson),
            }
        }
    }

    fn parse_identifier(&mut self) -> Result<String, CodecError> {
        let start = self.pos;
        match self.peek() {
            Some(byte) if byte.is_ascii_alphabetic() || byte == b'_' || byte == b'$' => {
                self.pos += 1;
            }
            _ => return Err(CodecError::InvalidJson),
        }
        while let Some(byte) = self.peek() {
            if byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'$' {
                self.pos += 1;
            } else {
                break;
            }
        }
        core::str::from_utf8(&self.bytes[start..self.pos])
            .map(String::from)
            .map_err(|_err| CodecError::InvalidJson)
    }

    fn parse_string(&mut self) -> Result<String, CodecError> {
        let quote = self.peek().ok_or(CodecError::InvalidJson)?;
        self.pos += 1;
        let mut out = String::new();
        loop {
            let byte = self.peek().ok_or(CodecError::InvalidJson)?;
            match byte {
                b if b == quote => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    self.parse_escape(&mut out)?;
                }
                b'\n' | b'\r' => return Err(CodecError::InvalidJson),
                b if b < 0x20 && b != b'\t' => return Err(CodecError::InvalidJson),
                _ => {
                    let start = self.pos;
                    while let Some(next) = self.peek() {
                        if next == quote || next == b'\\' || next == b'\n' || next == b'\r' || (next < 0x20 && next != b'\t') {
                            break;
                        }
                        self.pos += 1;
                    }
                    let slice = core::str::from_utf8(&self.bytes[start..self.pos])
                        .map_err(|_err| CodecError::InvalidUtf8)?;
                    out.push_str(slice);
                }
            }
        }
    }

    fn parse_escape(&mut self, out: &mut String) -> Result<(), CodecError> {
        let byte = self.peek().ok_or(CodecError::InvalidJson)?;
        self.pos += 1;
        match byte {
            b'\'' => out.push('\''),
            b'"' => out.push('"'),
            b'\\' => out.push('\\'),
            b'/' => out.push('/'),
            b'b' => out.push('\u{8}'),
            b'f' => out.push('\u{c}'),
            b'n' => out.push('\n'),
            b'r' => out.push('\r'),
            b't' => out.push('\t'),
            b'v' => out.push('\u{b}'),
            b'0' => out.push('\0'),
            b'\n' => {}
            b'\r' => {
                if self.peek() == Some(b'\n') {
                    self.pos += 1;
                }
            }
            b'x' => {
                let high = self.hex_nibble()?;
                let low = self.hex_nibble()?;
                let code = (high << 4) | low;
                out.push(char::from(code));
            }
            b'u' => {
                let mut code: u32 = 0;
                for _ in 0..4 {
                    code = (code << 4) | u32::from(self.hex_nibble()?);
                }
                if (0xD800..0xDC00).contains(&code) {
                    if self.peek() != Some(b'\\') || self.bytes.get(self.pos + 1) != Some(&b'u') {
                        return Err(CodecError::InvalidJson);
                    }
                    self.pos += 2;
                    let mut low: u32 = 0;
                    for _ in 0..4 {
                        low = (low << 4) | u32::from(self.hex_nibble()?);
                    }
                    if !(0xDC00..0xE000).contains(&low) {
                        return Err(CodecError::InvalidJson);
                    }
                    code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
                } else if (0xDC00..0xE000).contains(&code) {
                    return Err(CodecError::InvalidJson);
                }
                let character = char::from_u32(code).ok_or(CodecError::InvalidJson)?;
                out.push(character);
            }
            _ => return Err(CodecError::InvalidJson),
        }
        Ok(())
    }

    fn hex_nibble(&mut self) -> Result<u8, CodecError> {
        let byte = self.peek().ok_or(CodecError::InvalidJson)?;
        self.pos += 1;
        match byte {
            b'0'..=b'9' => Ok(byte - b'0'),
            b'a'..=b'f' => Ok(byte - b'a' + 10),
            b'A'..=b'F' => Ok(byte - b'A' + 10),
            _ => Err(CodecError::InvalidJson),
        }
    }

    fn parse_number(&mut self) -> Result<JsonValue, CodecError> {
        let start = self.pos;
        let mut negative = false;
        if matches!(self.peek(), Some(b'-' | b'+')) {
            negative = self.peek() == Some(b'-');
            self.pos += 1;
        }
        if self.bytes[self.pos..].starts_with(b"Infinity") || self.bytes[self.pos..].starts_with(b"NaN") {
            return Err(CodecError::NonFiniteNumber);
        }
        if self.bytes[self.pos..].starts_with(b"0x") || self.bytes[self.pos..].starts_with(b"0X") {
            self.pos += 2;
            let digits_start = self.pos;
            let mut value: u64 = 0;
            while let Some(byte) = self.peek() {
                let digit = match byte {
                    b'0'..=b'9' => u64::from(byte - b'0'),
                    b'a'..=b'f' => u64::from(byte - b'a' + 10),
                    b'A'..=b'F' => u64::from(byte - b'A' + 10),
                    _ => break,
                };
                value = value
                    .checked_mul(16)
                    .and_then(|current| current.checked_add(digit))
                    .ok_or(CodecError::NonFiniteNumber)?;
                self.pos += 1;
            }
            if self.pos == digits_start {
                return Err(CodecError::InvalidJson);
            }
            let signed = if negative { -i128::from(value) } else { i128::from(value) };
            return Ok(if let Ok(integer) = i64::try_from(signed) {
                JsonValue::Integer(integer)
            } else {
                JsonValue::RawNumber(signed.to_string())
            });
        }
        let mut digits = 0_usize;
        while let Some(byte) = self.peek() {
            if byte.is_ascii_digit() {
                digits += 1;
                self.pos += 1;
            } else {
                break;
            }
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            while let Some(byte) = self.peek() {
                if byte.is_ascii_digit() {
                    digits += 1;
                    self.pos += 1;
                } else {
                    break;
                }
            }
        }
        if digits == 0 {
            return Err(CodecError::InvalidJson);
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'-' | b'+')) {
                self.pos += 1;
            }
            let mut exponent_digits = 0_usize;
            while let Some(byte) = self.peek() {
                if byte.is_ascii_digit() {
                    exponent_digits += 1;
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if exponent_digits == 0 {
                return Err(CodecError::InvalidJson);
            }
        }
        let text = core::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_err| CodecError::InvalidJson)?;
        if is_float {
            let parsed: f64 = text.parse().map_err(|_err| CodecError::InvalidJson)?;
            if !parsed.is_finite() {
                return Err(CodecError::NonFiniteNumber);
            }
            Ok(JsonValue::Float(parsed))
        } else if let Ok(integer) = text.parse::<i64>() {
            Ok(JsonValue::Integer(integer))
        } else {
            Ok(JsonValue::RawNumber(String::from(text)))
        }
    }
}


#[cfg(test)]
mod tests {
    use alloc::collections::BTreeMap;
    use alloc::string::String;
    use alloc::vec;

    use super::{JsonValue, parse_json5, parse_json5_with_limits};
    use crate::error::CodecError;
    use crate::json::JsonLimits;

    #[test]
    fn json5_corpus_covers_comments_quotes_keys_and_trailing_commas() {
        let input = "{\n  // leading comment\n  unquoted: 'single',\n  \"quoted\": \"double\",\n  list: [1, .5, 5., 0x10,],\n  /* block */ nested: { inner: true, },\n}";
        let value = parse_json5(input).expect("json5 corpus parses");
        let JsonValue::Object(root) = &value else {
            panic!("expected object: {value:?}");
        };
        assert_eq!(root.get("unquoted"), Some(&JsonValue::String(String::from("single"))));
        assert_eq!(root.get("quoted"), Some(&JsonValue::String(String::from("double"))));
        assert_eq!(
            root.get("list"),
            Some(&JsonValue::Array(vec![
                JsonValue::Integer(1),
                JsonValue::Float(0.5),
                JsonValue::Float(5.0),
                JsonValue::Integer(16),
            ]))
        );
        assert_eq!(
            root.get("nested"),
            Some(&JsonValue::Object(BTreeMap::from([(
                String::from("inner"),
                JsonValue::Bool(true),
            )])))
        );
    }

    #[test]
    fn json5_escapes_cover_hex_unicode_and_line_continuation() {
        let value = parse_json5("'\\x41B\\u00e9C'").expect("escapes parse");
        assert_eq!(value, JsonValue::String(String::from("AB\u{e9}C")));
        let continued = parse_json5("'one\\\ntwo'").expect("continuation parses");
        assert_eq!(continued, JsonValue::String(String::from("onetwo")));
        assert_eq!(
            parse_json5(r"'\uD83D\uDE00'").expect("surrogate pair parses"),
            JsonValue::String(String::from("\u{1F600}"))
        );
        assert!(parse_json5(r"'\uD83D lone'").is_err(), "lone high surrogate rejected");
        assert!(parse_json5(r"'\uDE00 lone'").is_err(), "lone low surrogate rejected");
        assert!(parse_json5("'bad\u{1}raw'").is_err(), "raw control byte rejected");
        let controls = parse_json5(r#""\v\0\t""#).expect("control escapes parse");
        assert_eq!(controls, JsonValue::String(String::from("\u{b}\0\t")));
    }

    #[test]
    fn json5_rejects_hostile_and_non_finite_inputs() {
        assert_eq!(parse_json5("{a:1,a:2}"), Err(CodecError::DuplicateKey), "duplicate key");
        assert_eq!(parse_json5("9223372036854775808").expect("big decimal"), JsonValue::RawNumber(String::from("9223372036854775808")), "decimal beyond i64 preserved");
        assert_eq!(parse_json5("0xFFFFFFFFFFFFFFFF").expect("big hex"), JsonValue::RawNumber(String::from("18446744073709551615")), "hex beyond i64 preserved as decimal lexeme");
        assert_eq!(parse_json5("[Infinity]"), Err(CodecError::NonFiniteNumber), "infinity literal");
        assert_eq!(parse_json5("[NaN]"), Err(CodecError::NonFiniteNumber), "nan literal");
        assert_eq!(parse_json5("[1e999]"), Err(CodecError::NonFiniteNumber), "overflow");
        assert!(parse_json5("[1,").is_err(), "truncated array");
        assert!(parse_json5("{1bad: 2}").is_err(), "numeric key rejected");
        assert!(parse_json5("/* unterminated").is_err(), "unterminated comment");
        assert!(parse_json5("'unterminated").is_err(), "unterminated string");
        let mut deep = "[".repeat(200);
        deep.push_str(&"]".repeat(200));
        assert_eq!(parse_json5(&deep), Err(CodecError::SizeLimitExceeded), "depth cap");
        let limits = JsonLimits { max_bytes: 4, ..JsonLimits::default() };
        assert_eq!(
            parse_json5_with_limits("[1,2,3]", limits),
            Err(CodecError::SizeLimitExceeded),
            "byte cap"
        );
    }
}
