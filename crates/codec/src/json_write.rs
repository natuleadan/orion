//! JSON serialization: compact output and opt-in pretty output.

use alloc::string::{String, ToString};
use core::fmt::Write as _;

use crate::error::CodecError;
use crate::json::{JsonValue, is_valid_number_lexeme};

/// Serializes a [`JsonValue`] into compact RFC 8259 JSON text.
///
/// # Errors
///
/// Returns [`CodecError::NonFiniteNumber`] if a float is `NaN` or infinite, and
/// [`CodecError::InvalidJson`] if a [`JsonValue::RawNumber`] lexeme is not a
/// syntactically valid JSON number.
pub fn to_json_string(value: &JsonValue) -> Result<String, CodecError> {
    to_json_string_with_limits(value, &crate::depth_limits::DepthLimits::default())
}

/// Serializes under an explicit nesting-depth ceiling.
///
/// # Errors
///
/// Returns [`CodecError`] like [`to_json_string`], or
/// [`CodecError::SizeLimitExceeded`] past the depth ceiling.
pub fn to_json_string_with_limits(value: &JsonValue, limits: &crate::depth_limits::DepthLimits) -> Result<String, CodecError> {
    let mut out = String::new();
    write_json_value(value, &mut out, None, 0, limits.max_depth)?;
    Ok(out)
}

/// Serializes a [`JsonValue`] pretty-printed with two-space indentation.
///
/// Empty containers stay collapsed (`[]` / `{}`); non-empty containers put
/// each element on its own line.
///
/// # Errors
///
/// Returns [`CodecError::NonFiniteNumber`] if a float is `NaN` or infinite, and
/// [`CodecError::InvalidJson`] if a [`JsonValue::RawNumber`] lexeme is invalid.
pub fn to_json_string_pretty(value: &JsonValue) -> Result<String, CodecError> {
    to_json_string_pretty_with_indent(value, "  ")
}

/// Serializes a [`JsonValue`] pretty-printed with a custom `indent`.
///
/// The indent must be one to eight spaces or tabs.
///
/// # Errors
///
/// Returns [`CodecError::InvalidJson`] for an invalid indent or an invalid
/// [`JsonValue::RawNumber`] lexeme, and [`CodecError::NonFiniteNumber`] for a
/// non-finite float.
pub fn to_json_string_pretty_with_indent(value: &JsonValue, indent: &str) -> Result<String, CodecError> {
    if !valid_indent(indent) {
        return Err(CodecError::InvalidJson);
    }
    let mut out = String::new();
    write_json_value(value, &mut out, Some(indent), 0, crate::depth_limits::DepthLimits::default().max_depth)?;
    Ok(out)
}

fn valid_indent(indent: &str) -> bool {
    !indent.is_empty()
        && indent.len() <= 8
        && indent.bytes().all(|byte| byte == b' ' || byte == b'\t')
}

fn write_newline_indent(out: &mut String, indent: &str, depth: usize) {
    out.push('\n');
    for _ in 0..depth {
        out.push_str(indent);
    }
}

fn write_json_value(value: &JsonValue, out: &mut String, indent: Option<&str>, depth: usize, max_depth: usize) -> Result<(), CodecError> {
    if depth > max_depth {
        return Err(CodecError::SizeLimitExceeded);
    }
    match value {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(true) => out.push_str("true"),
        JsonValue::Bool(false) => out.push_str("false"),
        JsonValue::Integer(n) => out.push_str(&n.to_string()),
        JsonValue::RawNumber(lexeme) => {
            if !is_valid_number_lexeme(lexeme) {
                return Err(CodecError::InvalidJson);
            }
            out.push_str(lexeme);
        }
        JsonValue::Float(f) => {
            if !f.is_finite() {
                return Err(CodecError::NonFiniteNumber);
            }
            let _ = write!(out, "{f}");
            if !out.rsplit(['[', ',', ':', '{', ' ']).next().is_some_and(|tail| tail.contains(['.', 'e', 'E'])) {
                out.push_str(".0");
            }
        }
        JsonValue::String(s) => write_escaped_string(s, out),
        JsonValue::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return Ok(());
            }
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                if let Some(indent) = indent {
                    write_newline_indent(out, indent, depth + 1);
                }
                write_json_value(item, out, indent, depth + 1, max_depth)?;
            }
            if let Some(indent) = indent {
                write_newline_indent(out, indent, depth);
            }
            out.push(']');
        }
        JsonValue::Object(map) => {
            if map.is_empty() {
                out.push_str("{}");
                return Ok(());
            }
            out.push('{');
            for (idx, (k, v)) in map.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                if let Some(indent) = indent {
                    write_newline_indent(out, indent, depth + 1);
                }
                write_escaped_string(k, out);
                out.push(':');
                if indent.is_some() {
                    out.push(' ');
                }
                write_json_value(v, out, indent, depth + 1, max_depth)?;
            }
            if let Some(indent) = indent {
                write_newline_indent(out, indent, depth);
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

#[cfg(test)]
mod float_render_tests {
    use alloc::string::String;
    use alloc::vec;

    use super::to_json_string;
    use crate::json::{JsonValue, parse_json};

    #[test]
    fn integral_floats_keep_their_fraction_marker_on_render() {
        for (value, expected) in [(JsonValue::Float(1.0), "1.0"), (JsonValue::Float(-4.0), "-4.0"), (JsonValue::Float(1.5), "1.5"), (JsonValue::Float(1e20), "100000000000000000000.0")] {
            let rendered = to_json_string(&value).expect("finite floats render");
            assert_eq!(rendered, expected, "float render keeps variant marker");
            let reparsed = parse_json(&rendered).expect("rendered float reparses");
            assert!(matches!(reparsed, JsonValue::Float(_)), "1.0 round-trips as Float, not Integer: {rendered}");
        }
        assert_eq!(to_json_string(&JsonValue::Integer(1)).expect("integer renders"), "1", "integers stay bare");
        let nested = JsonValue::Object([(String::from("a"), JsonValue::Array(vec![JsonValue::Float(2.0)]))].into_iter().collect());
        assert_eq!(to_json_string(&nested).expect("nested renders"), "{\"a\":[2.0]}", "nested floats keep marker");
    }
}
