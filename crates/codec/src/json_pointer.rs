//! Typed JSON path access over [`JsonValue`] and RFC 6901 pointer parsing.

use alloc::string::String;
use alloc::vec::Vec;

use crate::error::CodecError;
use crate::json::JsonValue;

/// One typed step of a JSON path: an object key or an array index.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[expect(clippy::exhaustive_enums, reason = "closed JSON pointer segment set")]
pub enum JsonPointerSegment {
    /// Object key lookup.
    Key(String),
    /// Array index lookup.
    Index(usize),
}

impl From<&str> for JsonPointerSegment {
    fn from(value: &str) -> Self {
        Self::Key(String::from(value))
    }
}

impl From<String> for JsonPointerSegment {
    fn from(value: String) -> Self {
        Self::Key(value)
    }
}

impl From<usize> for JsonPointerSegment {
    fn from(value: usize) -> Self {
        Self::Index(value)
    }
}

/// Resolves a typed `path` against `value`, returning `None` when any step is absent.
///
/// # Examples
///
/// ```
/// use orion_codec::json::JsonValue;
/// use orion_codec::json_pointer::{JsonPointerSegment, get_by_pointer};
///
/// let value = JsonValue::Object([(String::from("a"), JsonValue::Array(vec![JsonValue::Integer(7)]))].into_iter().collect());
/// let path = [JsonPointerSegment::Key(String::from("a")), JsonPointerSegment::Index(0)];
/// assert_eq!(get_by_pointer(&value, &path), Some(&JsonValue::Integer(7)));
/// assert_eq!(get_by_pointer(&value, &[JsonPointerSegment::Index(0)]), None);
/// ```
#[must_use]
pub fn get_by_pointer<'a>(value: &'a JsonValue, path: &[JsonPointerSegment]) -> Option<&'a JsonValue> {
    let mut current = value;
    for segment in path {
        current = match (current, segment) {
            (JsonValue::Object(map), JsonPointerSegment::Key(key)) => map.get(key.as_str())?,
            (JsonValue::Array(items), JsonPointerSegment::Index(index)) => items.get(*index)?,
            _ => return None,
        };
    }
    Some(current)
}

/// Parses an RFC 6901 JSON Pointer into raw (unescaped) segments.
///
/// The empty pointer resolves to the whole document; any other pointer must
/// start with `/`. Escapes are `~0` for `~` and `~1` for `/`.
///
/// # Errors
///
/// Returns [`CodecError::InvalidJson`] when the pointer does not start with
/// `/` or contains an invalid `~` escape.
pub fn parse_json_pointer(pointer: &str) -> Result<Vec<String>, CodecError> {
    if pointer.is_empty() {
        return Ok(Vec::new());
    }
    if !pointer.starts_with('/') {
        return Err(CodecError::InvalidJson);
    }
    let mut segments = Vec::new();
    for raw in pointer[1..].split('/') {
        segments.push(unescape_segment(raw)?);
    }
    Ok(segments)
}

/// Resolves an RFC 6901 `pointer` against `value`.
///
/// Array segments must be canonical indices (`0`, or digits without a leading
/// zero); object segments are used as keys verbatim.
///
/// # Errors
///
/// Returns [`CodecError::InvalidJson`] when the pointer itself is malformed.
pub fn get_by_json_pointer<'a>(value: &'a JsonValue, pointer: &str) -> Result<Option<&'a JsonValue>, CodecError> {
    let mut current = value;
    for segment in parse_json_pointer(pointer)? {
        current = match current {
            JsonValue::Object(map) => match map.get(segment.as_str()) {
                Some(next) => next,
                None => return Ok(None),
            },
            JsonValue::Array(items) => match parse_array_index(&segment) {
                Some(index) => match items.get(index) {
                    Some(next) => next,
                    None => return Ok(None),
                },
                None => return Ok(None),
            },
            _ => return Ok(None),
        };
    }
    Ok(Some(current))
}

fn parse_array_index(segment: &str) -> Option<usize> {
    if segment.is_empty() || !segment.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    if segment.len() > 1 && segment.starts_with('0') {
        return None;
    }
    segment.parse::<usize>().ok()
}

fn unescape_segment(raw: &str) -> Result<String, CodecError> {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch != '~' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('0') => out.push('~'),
            Some('1') => out.push('/'),
            _ => return Err(CodecError::InvalidJson),
        }
    }
    Ok(out)
}
