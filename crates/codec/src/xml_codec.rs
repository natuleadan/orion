//! Minimal XML codec over [`JsonValue`]. Mixed content (text interleaved
    //! with child elements) is aggregated: text segments concatenate into
    //! `#text` and their original interleaving order is not preserved.
//!
//! Mapping: object keys become child elements, keys starting with `@`
//! become attributes, the `#text` key carries mixed text content, and
//! repeated child elements decode to arrays. Leaf elements decode to
//! strings (XML is untyped); encoding renders scalars as text. Names must
//! match `[A-Za-z_][A-Za-z0-9_.-]*`.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::error::CodecError;
use crate::json::JsonValue;


fn is_valid_xml_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphabetic() || first == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
}

fn escape_text_into(out: &mut String, text: &str) {
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
}

fn escape_attr_into(out: &mut String, text: &str) {
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(ch),
        }
    }
}

fn scalar_text(value: &JsonValue) -> Result<String, CodecError> {
    Ok(match value {
        JsonValue::Null => String::new(),
        JsonValue::Bool(true) => String::from("true"),
        JsonValue::Bool(false) => String::from("false"),
        JsonValue::Integer(n) => n.to_string(),
        JsonValue::RawNumber(text) | JsonValue::String(text) => text.clone(),
        JsonValue::Float(f) => {
            if !f.is_finite() {
                return Err(CodecError::NonFiniteNumber);
            }
            f.to_string()
        }
        JsonValue::Array(_) | JsonValue::Object(_) => return Err(CodecError::InvalidJson),
    })
}

fn encode_element(out: &mut String, name: &str, value: &JsonValue, depth: usize, limits: crate::depth_limits::DepthLimits) -> Result<(), CodecError> {
    if depth > limits.max_depth {
        return Err(CodecError::SizeLimitExceeded);
    }
    if !is_valid_xml_name(name) {
        return Err(CodecError::InvalidJson);
    }
    match value {
        JsonValue::Array(items) => {
            if items.is_empty() {
                out.push('<');
                out.push_str(name);
                out.push_str("/>");
                return Ok(());
            }
            for item in items {
                encode_element(out, name, item, depth + 1, limits)?;
            }
            Ok(())
        }
        JsonValue::Object(map) => {
            out.push('<');
            out.push_str(name);
            for (key, entry) in map {
                if let Some(attr) = key.strip_prefix('@') {
                    if !is_valid_xml_name(attr) {
                        return Err(CodecError::InvalidJson);
                    }
                    let text = scalar_text(entry)?;
                    out.push(' ');
                    out.push_str(attr);
                    out.push_str("=\"");
                    escape_attr_into(out, &text);
                    out.push('"');
                }
            }
            out.push('>');
            for (key, entry) in map {
                if key == "#text" {
                    escape_text_into(out, &scalar_text(entry)?);
                } else if !key.starts_with('@') {
                    encode_element(out, key, entry, depth + 1, limits)?;
                }
            }
            out.push_str("</");
            out.push_str(name);
            out.push('>');
            Ok(())
        }
        JsonValue::Null => {
            out.push('<');
            out.push_str(name);
            out.push_str("/>");
            Ok(())
        }
        scalar => {
            out.push('<');
            out.push_str(name);
            out.push('>');
            escape_text_into(out, &scalar_text(scalar)?);
            out.push_str("</");
            out.push_str(name);
            out.push('>');
            Ok(())
        }
    }
}

/// Encodes `value` as an XML document (single-key objects become the root element).
/// # Errors
/// Returns [`CodecError::InvalidJson`] for invalid names, and [`CodecError::NonFiniteNumber`] for non-finite floats.
pub fn encode_xml(value: &JsonValue) -> Result<String, CodecError> { encode_xml_with_limits(value, &crate::depth_limits::DepthLimits::default()) }

/// Encodes one value under an explicit depth ceiling.
/// # Errors
/// Returns [`CodecError`] on invalid names, unsupported shapes, or past the depth ceiling.
pub fn encode_xml_with_limits(value: &JsonValue, limits: &crate::depth_limits::DepthLimits) -> Result<String, CodecError> {
    let mut out = String::new();
    match value {
        JsonValue::Object(map) if map.len() == 1 => {
            let (name, inner) = map.iter().next().ok_or(CodecError::InvalidJson)?;
            encode_element(&mut out, name, inner, 0, *limits)?;
        }
        JsonValue::Array(items) => {
            out.push_str("<root>");
            for item in items {
                encode_element(&mut out, "item", item, 0, *limits)?;
            }
            out.push_str("</root>");
        }
        other => encode_element(&mut out, "root", other, 0, *limits)?,
    }
    Ok(out)
}

struct Cursor<'a> {
    text: &'a str,
    pos: usize, max_depth: usize,
}

impl<'a> Cursor<'a> {
    fn rest(&self) -> &'a str {
        &self.text[self.pos..]
    }

    fn starts_with(&self, prefix: &str) -> bool {
        self.rest().starts_with(prefix)
    }

    fn bump(&mut self, count: usize) {
        self.pos += count;
    }

    fn skip_doctype(&mut self) -> Result<(), CodecError> {
        let mut depth = 0_usize;
        let mut quote: Option<char> = None;
        for ch in self.rest().chars() {
            self.bump(ch.len_utf8());
            match quote {
                Some(active) => { if ch == active { quote = None; } continue; }
                None if ch == '"' || ch == '\'' => { quote = Some(ch); continue; }
                None => {}
            }
            match ch {
                '[' => depth += 1,
                ']' => depth = depth.saturating_sub(1),
                '>' if depth == 0 => return Ok(()),
                _ => {}
            }
        }
        Err(CodecError::InvalidJson)
    }

    fn skip_until(&mut self, needle: &str) -> Result<(), CodecError> {
        match self.rest().find(needle) {
            Some(off) => {
                self.pos += off + needle.len();
                Ok(())
            }
            None => Err(CodecError::InvalidJson),
        }
    }

    fn skip_misc(&mut self) -> Result<(), CodecError> {
        loop {
            let rest = self.rest().trim_start();
            self.pos = self.text.len() - rest.len();
            if self.starts_with("<?") {
                self.skip_until("?>")?;
            } else if self.starts_with("<!--") {
                self.skip_until("-->")?;
            } else if self.starts_with("<!") {
                self.skip_doctype()?;
            } else {
                return Ok(());
            }
        }
    }
}

fn decode_entities(text: &str) -> Result<String, CodecError> {
    if !text.contains('&') {
        return Ok(String::from(text));
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let tail = &rest[amp + 1..];
        let Some(semi) = tail.find(';') else {
            return Err(CodecError::InvalidJson);
        };
        let entity = &tail[..semi];
        let decoded = match entity {
            "amp" => "&",
            "lt" => "<",
            "gt" => ">",
            "quot" => "\"",
            "apos" => "'",
            _ => {
                let code = if let Some(hex) = entity.strip_prefix("#x") {
                    if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) { return Err(CodecError::InvalidJson); }
                    u32::from_str_radix(hex, 16).map_err(|_e| CodecError::InvalidJson)?
                } else if let Some(dec) = entity.strip_prefix('#') {
                    if dec.is_empty() || !dec.bytes().all(|b| b.is_ascii_digit()) { return Err(CodecError::InvalidJson); }
                    dec.parse::<u32>().map_err(|_e| CodecError::InvalidJson)?
                } else {
                    return Err(CodecError::InvalidJson);
                };
                if code == 0 || code == 0x85 || (code < 0x20 && !matches!(code, 0x9 | 0xa | 0xd)) || matches!(code, 0xfffe | 0xffff) {
                    return Err(CodecError::InvalidJson);
                }
                let ch = char::from_u32(code).ok_or(CodecError::InvalidJson)?;
                out.push(ch);
                rest = &tail[semi + 1..];
                continue;
            }
        };
        out.push_str(decoded);
        rest = &tail[semi + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn parse_name(cursor: &mut Cursor<'_>) -> Result<String, CodecError> {
    let start = cursor.pos;
    let text = cursor.rest();
    let mut end = 0_usize;
    for (i, ch) in text.char_indices() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | ':') {
            end = i + ch.len_utf8();
        } else {
            break;
        }
    }
    let name = &text[..end];
    if !is_valid_xml_name(name) {
        return Err(CodecError::InvalidJson);
    }
    cursor.pos = start + end;
    Ok(String::from(name))
}

fn parse_element(cursor: &mut Cursor<'_>, depth: usize) -> Result<(String, JsonValue), CodecError> {
    if depth > cursor.max_depth {
        return Err(CodecError::SizeLimitExceeded);
    }
    if !cursor.starts_with("<") || cursor.starts_with("</") {
        return Err(CodecError::InvalidJson);
    }
    cursor.bump(1);
    let name = parse_name(cursor)?;
    let mut attrs: BTreeMap<String, String> = BTreeMap::new();
    let mut first_attr = true;
    loop {
        let before = cursor.pos;
        let rest = cursor.rest().trim_start();
        cursor.pos = cursor.text.len() - rest.len();
        if !first_attr && cursor.pos == before && !cursor.starts_with("/>") && !cursor.starts_with(">") {
            return Err(CodecError::InvalidJson);
        }
        if cursor.starts_with("/>") {
            cursor.bump(2);
            return Ok((name, finish_element(attrs, &[], String::new())));
        }
        if cursor.starts_with(">") {
            cursor.bump(1);
            break;
        }
        if cursor.rest().is_empty() {
            return Err(CodecError::InvalidJson);
        }
        let attr_name = parse_name(cursor)?;
        let rest = cursor.rest().trim_start();
        cursor.pos = cursor.text.len() - rest.len();
        if !cursor.starts_with("=") {
            return Err(CodecError::InvalidJson);
        }
        cursor.bump(1);
        let rest = cursor.rest().trim_start();
        cursor.pos = cursor.text.len() - rest.len();
        let quote = rest.chars().next().ok_or(CodecError::InvalidJson)?;
        if quote != '"' && quote != '\'' {
            return Err(CodecError::InvalidJson);
        }
        cursor.bump(1);
        let value_start = cursor.pos;
        let Some(close) = cursor.rest().find(quote) else {
            return Err(CodecError::InvalidJson);
        };
        let raw_value = &cursor.text[value_start..value_start + close];
        cursor.pos = value_start + close + 1;
        if raw_value.contains('<') || attrs.contains_key(&attr_name) {
            return Err(CodecError::InvalidJson);
        }
        first_attr = false;
        attrs.insert(attr_name, decode_entities(raw_value)?);
    }
    let mut children: Vec<(String, JsonValue)> = Vec::new();
    let mut text = String::new();
    loop {
        if cursor.starts_with("</") {
            cursor.bump(2);
            let close_name = parse_name(cursor)?;
            let rest = cursor.rest().trim_start();
            cursor.pos = cursor.text.len() - rest.len();
            if !cursor.starts_with(">") || close_name != name {
                return Err(CodecError::InvalidJson);
            }
            cursor.bump(1);
            return Ok((name, finish_element(attrs, &children, text)));
        }
        if cursor.rest().is_empty() {
            return Err(CodecError::InvalidJson);
        }
        if cursor.starts_with("<!--") {
            cursor.skip_until("-->")?;
            continue;
        }
        if cursor.starts_with("<![CDATA[") {
            cursor.bump("<![CDATA[".len());
            let start = cursor.pos;
            let Some(end) = cursor.rest().find("]]>") else {
                return Err(CodecError::InvalidJson);
            };
            text.push_str(&cursor.text[start..start + end]);
            cursor.pos = start + end + 3;
            continue;
        }
        if cursor.starts_with("<?") {
            cursor.skip_until("?>")?;
            continue;
        }
        if cursor.starts_with("<") {
            let (child_name, child_value) = parse_element(cursor, depth + 1)?;
            children.push((child_name, child_value));
            continue;
        }
        let next = cursor.rest().find('<').unwrap_or(cursor.rest().len());
        let raw = &cursor.text[cursor.pos..cursor.pos + next];
        text.push_str(&decode_entities(raw)?);
        cursor.pos += next;
    }
}

fn finish_element(
    attrs: BTreeMap<String, String>,
    children: &[(String, JsonValue)],
    text: String,
) -> JsonValue {
    if attrs.is_empty() && children.is_empty() {
        return JsonValue::String(text);
    }
    let mut map = BTreeMap::new();
    for (key, value) in attrs {
        map.insert(format!("@{key}"), JsonValue::String(value));
    }
    let mut groups: BTreeMap<String, Vec<JsonValue>> = BTreeMap::new();
    for (name, value) in children {
        groups.entry(name.clone()).or_default().push(value.clone());
    }
    for (name, mut group) in groups {
        let value = if group.len() == 1 {
            group.pop().unwrap_or(JsonValue::Null)
        } else {
            JsonValue::Array(group)
        };
        map.insert(name, value);
    }
    if !text.trim().is_empty() {
        map.insert(String::from("#text"), JsonValue::String(text));
    }
    JsonValue::Object(map)
}

/// Decodes one XML document into `{root_name: inner}`.
///
/// # Errors
///
/// Returns [`CodecError::InvalidJson`] for malformed XML or non-UTF-8
/// input and [`CodecError::SizeLimitExceeded`] past the depth cap.
pub fn decode_xml(bytes: &[u8]) -> Result<JsonValue, CodecError> {
    decode_xml_with_limits(bytes, &crate::depth_limits::DepthLimits::default())
}

/// Decodes one XML document under an explicit depth ceiling.
/// # Errors
/// Returns [`CodecError`] on malformed input or past the depth ceiling.
pub fn decode_xml_with_limits(bytes: &[u8], limits: &crate::depth_limits::DepthLimits) -> Result<JsonValue, CodecError> {
    let text = core::str::from_utf8(bytes).map_err(|_e| CodecError::InvalidUtf8)?;
    let mut cursor = Cursor { text, pos: 0, max_depth: limits.max_depth };
    cursor.skip_misc()?;
    let (root_name, inner) = parse_element(&mut cursor, 0)?;
    cursor.skip_misc()?;
    if !cursor.rest().trim().is_empty() {
        return Err(CodecError::InvalidJson);
    }
    let mut map = BTreeMap::new();
    map.insert(root_name, inner);
    Ok(JsonValue::Object(map))
}

#[cfg(test)]
mod tests {
    use super::{decode_xml, encode_xml};
    use crate::json::JsonValue;
    use alloc::collections::BTreeMap;
    use alloc::string::String;
    use alloc::vec;

    #[test]
    fn objects_attrs_and_text_roundtrip() {
        let value = JsonValue::Object(BTreeMap::from([(
            String::from("user"),
            JsonValue::Object(BTreeMap::from([
                (String::from("@id"), JsonValue::String(String::from("7"))),
                (String::from("#text"), JsonValue::String(String::from("Ada & Co"))),
                (String::from("role"), JsonValue::String(String::from("admin"))),
            ])),
        )]));
        let xml = encode_xml(&value).expect("encode");
        assert_eq!(xml, "<user id=\"7\">Ada &amp; Co<role>admin</role></user>");
        assert_eq!(decode_xml(xml.as_bytes()).expect("decode"), value);
    }

    #[test]
    fn repeated_children_decode_to_arrays() {
        let decoded = decode_xml(b"<root><item>1</item><item>2</item><one>x</one></root>").expect("decode");
        let JsonValue::Object(root) = &decoded else {
            panic!("expected object root");
        };
        let JsonValue::Object(inner) = root.get("root").expect("root key") else {
            panic!("expected object inner");
        };
        assert_eq!(
            inner.get("item"),
            Some(&JsonValue::Array(vec![JsonValue::String(String::from("1")), JsonValue::String(String::from("2"))]))
        );
        assert_eq!(inner.get("one"), Some(&JsonValue::String(String::from("x"))));
    }

    #[test]
    fn malformed_documents_are_rejected() {
        assert!(decode_xml(b"<a><b></a>").is_err(), "mismatched tags");
        assert!(decode_xml(b"<a>text").is_err(), "unclosed root");
        assert!(decode_xml(b"<1bad>x</1bad>").is_err(), "invalid name start");
        let bad = JsonValue::Object(BTreeMap::from([(String::from("9bad"), JsonValue::Integer(1))]));
        assert!(encode_xml(&bad).is_err(), "invalid encode name");
    }
}
