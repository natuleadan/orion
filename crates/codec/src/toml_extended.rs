//! Extended TOML 1.0/1.1 subset parser (`#![no_std]` + `alloc`): floats, RFC 3339
//! datetimes, dotted keys, inline tables, `[[array_of_tables]]`, literal/multiline
//! strings, radix/underscore integers, and comma-safe nested arrays.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use crate::error::CodecError;
use crate::toml::TomlLimits;

/// Rich TOML 1.0/1.1 value model (superset of [`crate::toml::TomlValue`]).
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum TomlExtendedValue {
    /// UTF-8 string (basic, literal, or multiline).
    String(String),
    /// Signed 64-bit integer (decimal, `0x`, `0o`, `0b`, underscores).
    Integer(i64),
    /// IEEE 754 `f64` (`1.5`, `1e3`, `inf`, `-inf`, `nan`).
    Float(f64),
    /// Boolean (`true` / `false`).
    Boolean(bool),
    /// RFC 3339 offset datetime, local datetime, local date, or local time.
    DateTime(String),
    /// Homogeneous or mixed array.
    Array(Vec<Self>),
    /// Nested table mapping keys to values.
    Table(BTreeMap<String, Self>),
}

/// Parses a TOML 1.0/1.1 document under `limits`.
///
/// # Errors
///
/// Returns [`CodecError::SizeLimitExceeded`] or [`CodecError::InvalidToml`].
pub fn parse_toml_extended(
    input: &str,
    limits: &TomlLimits,
) -> Result<BTreeMap<String, TomlExtendedValue>, CodecError> {
    if input.len() > limits.max_bytes {
        return Err(CodecError::SizeLimitExceeded);
    }
    let mut root: BTreeMap<String, TomlExtendedValue> = BTreeMap::new();
    let mut current_path: Vec<String> = Vec::new();
    let mut is_array_table = false;
    let lines: Vec<&str> = input.lines().collect();
    let mut idx = 0_usize;

    while idx < lines.len() {
        let trimmed = strip_comment(lines[idx]).trim();
        idx += 1;
        if trimmed.is_empty() {
            continue;
        }
        if let Some(inner) = trimmed.strip_prefix("[[").and_then(|s| s.strip_suffix("]]")) {
            let path = parse_dotted_key(inner.trim())?;
            if path.len() > limits.max_depth {
                return Err(CodecError::SizeLimitExceeded);
            }
            ensure_array_table_slot(&mut root, &path)?;
            current_path = path;
            is_array_table = true;
            continue;
        }
        if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            let path = parse_dotted_key(inner.trim())?;
            if path.len() > limits.max_depth {
                return Err(CodecError::SizeLimitExceeded);
            }
            ensure_table_path(&mut root, &path)?;
            current_path = path;
            is_array_table = false;
            continue;
        }
        let Some((lhs, rhs_first)) = trimmed.split_once('=') else {
            return Err(CodecError::InvalidToml);
        };
        let key_path = parse_dotted_key(lhs.trim())?;
        if current_path.len().saturating_add(key_path.len()) > limits.max_depth {
            return Err(CodecError::SizeLimitExceeded);
        }
        let rhs_trim = rhs_first.trim();
        let value = if let Some(after) = rhs_trim.strip_prefix("\"\"\"") {
            parse_multiline_string(after, MultilineKind::Basic, &lines, &mut idx)?
        } else if let Some(after) = rhs_trim.strip_prefix("'''") {
            parse_multiline_string(after, MultilineKind::Literal, &lines, &mut idx)?
        } else {
            parse_ext_value(rhs_trim, 0, limits.max_depth)?
        };

        let target = if is_array_table {
            get_last_array_table_mut(&mut root, &current_path)?
        } else {
            ensure_table_path(&mut root, &current_path)?
        };
        insert_dotted_value(target, &key_path, value)?;
    }
    Ok(root)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MultilineKind {
    Basic,
    Literal,
}

fn parse_multiline_string(
    first_after: &str,
    kind: MultilineKind,
    lines: &[&str],
    idx: &mut usize,
) -> Result<TomlExtendedValue, CodecError> {
    let delim = match kind {
        MultilineKind::Basic => "\"\"\"",
        MultilineKind::Literal => "'''",
    };
    if let Some(end) = first_after.find(delim) {
        if !strip_comment(&first_after[end + 3..]).trim().is_empty() {
            return Err(CodecError::InvalidToml);
        }
        let raw = &first_after[..end];
        let text = match kind {
            MultilineKind::Basic => parse_basic_string(raw)?,
            MultilineKind::Literal => String::from(raw),
        };
        return Ok(TomlExtendedValue::String(text));
    }
    let mut out = String::new();
    if !first_after.is_empty() {
        out.push_str(first_after);
        out.push('\n');
    }
    while *idx < lines.len() {
        let line = lines[*idx];
        *idx += 1;
        if let Some(end) = line.find(delim) {
            if !strip_comment(&line[end + 3..]).trim().is_empty() {
                return Err(CodecError::InvalidToml);
            }
            out.push_str(&line[..end]);
            let text = match kind {
                MultilineKind::Basic => parse_basic_string(&out)?,
                MultilineKind::Literal => out,
            };
            return Ok(TomlExtendedValue::String(text));
        }
        out.push_str(line);
        out.push('\n');
    }
    Err(CodecError::InvalidToml)
}

fn parse_dotted_key(raw: &str) -> Result<Vec<String>, CodecError> {
    if raw.is_empty() {
        return Err(CodecError::InvalidToml);
    }
    let mut keys = Vec::new();
    for seg in split_top_level(raw, '.')? {
        let s = seg.trim();
        if s.is_empty() {
            return Err(CodecError::InvalidToml);
        }
        let unquoted = if let Some(inner) = s.strip_prefix('"').and_then(|x| x.strip_suffix('"')) {
            parse_basic_string(inner)?
        } else if let Some(inner) = s.strip_prefix('\'').and_then(|x| x.strip_suffix('\'')) {
            String::from(inner)
        } else {
            if !s
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            {
                return Err(CodecError::InvalidToml);
            }
            String::from(s)
        };
        keys.push(unquoted);
    }
    Ok(keys)
}

fn ensure_table_path<'a>(
    root: &'a mut BTreeMap<String, TomlExtendedValue>,
    path: &[String],
) -> Result<&'a mut BTreeMap<String, TomlExtendedValue>, CodecError> {
    let mut cur = root;
    for seg in path {
        let entry = cur
            .entry(seg.clone())
            .or_insert_with(|| TomlExtendedValue::Table(BTreeMap::new()));
        match entry {
            TomlExtendedValue::Table(map) => cur = map,
            _ => return Err(CodecError::InvalidToml),
        }
    }
    Ok(cur)
}

fn ensure_array_table_slot(
    root: &mut BTreeMap<String, TomlExtendedValue>,
    path: &[String],
) -> Result<(), CodecError> {
    let Some((last, prefix)) = path.split_last() else {
        return Err(CodecError::InvalidToml);
    };
    let parent = ensure_table_path(root, prefix)?;
    let entry = parent
        .entry(last.clone())
        .or_insert_with(|| TomlExtendedValue::Array(Vec::new()));
    let TomlExtendedValue::Array(arr) = entry else {
        return Err(CodecError::InvalidToml);
    };
    arr.push(TomlExtendedValue::Table(BTreeMap::new()));
    Ok(())
}

fn get_last_array_table_mut<'a>(
    root: &'a mut BTreeMap<String, TomlExtendedValue>,
    path: &[String],
) -> Result<&'a mut BTreeMap<String, TomlExtendedValue>, CodecError> {
    let Some((last, prefix)) = path.split_last() else {
        return Err(CodecError::InvalidToml);
    };
    let parent = ensure_table_path(root, prefix)?;
    let Some(TomlExtendedValue::Array(arr)) = parent.get_mut(last) else {
        return Err(CodecError::InvalidToml);
    };
    let Some(TomlExtendedValue::Table(map)) = arr.last_mut() else {
        return Err(CodecError::InvalidToml);
    };
    Ok(map)
}

fn insert_dotted_value(
    table: &mut BTreeMap<String, TomlExtendedValue>,
    path: &[String],
    value: TomlExtendedValue,
) -> Result<(), CodecError> {
    let Some((last, prefix)) = path.split_last() else {
        return Err(CodecError::InvalidToml);
    };
    let leaf = ensure_table_path(table, prefix)?;
    if leaf.contains_key(last) {
        return Err(CodecError::InvalidToml);
    }
    leaf.insert(last.clone(), value);
    Ok(())
}

fn parse_ext_value(raw: &str, depth: usize, max_depth: usize) -> Result<TomlExtendedValue, CodecError> {
    if depth > max_depth {
        return Err(CodecError::SizeLimitExceeded);
    }
    let s = raw.trim();
    if s.is_empty() {
        return Err(CodecError::InvalidToml);
    }
    if s == "true" {
        return Ok(TomlExtendedValue::Boolean(true));
    }
    if s == "false" {
        return Ok(TomlExtendedValue::Boolean(false));
    }
    if let Some(inner) = s.strip_prefix('"').and_then(|x| x.strip_suffix('"')) {
        return parse_basic_string(inner).map(TomlExtendedValue::String);
    }
    if let Some(inner) = s.strip_prefix('\'').and_then(|x| x.strip_suffix('\'')) {
        return Ok(TomlExtendedValue::String(String::from(inner)));
    }
    if let Some(inner) = s.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
        let mut items = Vec::new();
        for elem in split_top_level(inner, ',')? {
            let trimmed = elem.trim();
            if !trimmed.is_empty() {
                items.push(parse_ext_value(trimmed, depth + 1, max_depth)?);
            }
        }
        return Ok(TomlExtendedValue::Array(items));
    }
    if let Some(inner) = s.strip_prefix('{').and_then(|x| x.strip_suffix('}')) {
        let mut map = BTreeMap::new();
        for entry in split_top_level(inner, ',')? {
            let trimmed = entry.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some((k, v)) = trimmed.split_once('=') else {
                return Err(CodecError::InvalidToml);
            };
            let path = parse_dotted_key(k.trim())?;
            let val = parse_ext_value(v.trim(), depth + 1, max_depth)?;
            insert_dotted_value(&mut map, &path, val)?;
        }
        return Ok(TomlExtendedValue::Table(map));
    }
    if is_rfc3339_datetime_like(s) {
        return Ok(TomlExtendedValue::DateTime(String::from(s)));
    }
    let clean: String = s.chars().filter(|&c| c != '_').collect();
    if let Some(hex) = clean.strip_prefix("0x") {
        let v = i64::from_str_radix(hex, 16).map_err(|_e| CodecError::InvalidToml)?;
        return Ok(TomlExtendedValue::Integer(v));
    }
    if let Some(oct) = clean.strip_prefix("0o") {
        let v = i64::from_str_radix(oct, 8).map_err(|_e| CodecError::InvalidToml)?;
        return Ok(TomlExtendedValue::Integer(v));
    }
    if let Some(bin) = clean.strip_prefix("0b") {
        let v = i64::from_str_radix(bin, 2).map_err(|_e| CodecError::InvalidToml)?;
        return Ok(TomlExtendedValue::Integer(v));
    }
    if let Ok(int_val) = clean.parse::<i64>() {
        return Ok(TomlExtendedValue::Integer(int_val));
    }
    match clean.as_str() {
        "inf" | "+inf" => return Ok(TomlExtendedValue::Float(f64::INFINITY)),
        "-inf" => return Ok(TomlExtendedValue::Float(f64::NEG_INFINITY)),
        "nan" | "+nan" | "-nan" => return Ok(TomlExtendedValue::Float(f64::NAN)),
        _ => {}
    }
    if (clean.contains('.') || clean.contains('e') || clean.contains('E'))
        && let Ok(f) = clean.parse::<f64>()
    {
        return Ok(TomlExtendedValue::Float(f));
    }
    Err(CodecError::InvalidToml)
}

fn parse_basic_string(inner: &str) -> Result<String, CodecError> {
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                _ => return Err(CodecError::InvalidToml),
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

fn split_top_level(input: &str, sep: char) -> Result<Vec<&str>, CodecError> {
    let mut parts = Vec::new();
    let mut start = 0_usize;
    let mut bracket = 0_usize;
    let mut brace = 0_usize;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (idx, ch) in input.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if let Some(q) = quote {
            if q == '"' && ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
        } else {
            match ch {
                '"' | '\'' => quote = Some(ch),
                '[' => bracket += 1,
                ']' => bracket = bracket.checked_sub(1).ok_or(CodecError::InvalidToml)?,
                '{' => brace += 1,
                '}' => brace = brace.checked_sub(1).ok_or(CodecError::InvalidToml)?,
                c if c == sep && bracket == 0 && brace == 0 => {
                    parts.push(&input[start..idx]);
                    start = idx + c.len_utf8();
                }
                _ => {}
            }
        }
    }
    if quote.is_some() || bracket != 0 || brace != 0 {
        return Err(CodecError::InvalidToml);
    }
    parts.push(&input[start..]);
    Ok(parts)
}

fn strip_comment(line: &str) -> &str {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if let Some(q) = quote {
            if q == '"' && ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
        } else if matches!(ch, '"' | '\'') {
            quote = Some(ch);
        } else if ch == '#' {
            return &line[..idx];
        }
    }
    line
}

fn all_digits(slice: &[u8]) -> bool {
    slice.iter().all(u8::is_ascii_digit)
}

fn is_rfc3339_datetime_like(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() >= 10 && b[4] == b'-' && b[7] == b'-' {
        if !all_digits(&b[0..4]) || !all_digits(&b[5..7]) || !all_digits(&b[8..10]) {
            return false;
        }
        let month = (b[5] - b'0') * 10 + (b[6] - b'0');
        let day = (b[8] - b'0') * 10 + (b[9] - b'0');
        if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
            return false;
        }
        return b.len() == 10
            || (matches!(b[10], b'T' | b't' | b' ') && is_valid_time_with_offset(&b[11..]));
    }
    is_valid_time_with_offset(b)
}

fn is_valid_time_with_offset(b: &[u8]) -> bool {
    if b.len() < 8 || b[2] != b':' || b[5] != b':'
        || !all_digits(&b[0..2]) || !all_digits(&b[3..5]) || !all_digits(&b[6..8])
    {
        return false;
    }
    let rest = match b[8..].strip_prefix(b".") {
        Some(after) => {
            let n = after.iter().take_while(|c| c.is_ascii_digit()).count();
            if n == 0 { return false; }
            &after[n..]
        }
        None => &b[8..],
    };
    rest.is_empty() || rest == b"Z" || rest == b"z"
        || (rest.len() == 6 && matches!(rest[0], b'+' | b'-') && rest[3] == b':'
            && all_digits(&rest[1..3]) && all_digits(&rest[4..6]))
}

#[cfg(test)]
mod tests {
    use super::{TomlExtendedValue, parse_toml_extended};
    use crate::error::CodecError;
    use crate::toml::TomlLimits;

    #[test]
    fn parses_floats_datetimes_dotted_keys_inline_tables_and_array_of_tables() {
        let doc = "a.b = 1_000\n\"quoted.key\" = 42\nratio = 1.5\nhex = 0xff\n\
created = 2026-12-28T10:00:00Z\ninline = { host = '127.0.0.1', ports = [80, 443] }\n\
multi = \"\"\"\nline1\\t\nline2\"\"\"\n[[servers]]\nname = \"alpha,beta\"\n[[servers]]\nname = \"gamma\"\n";
        let parsed = parse_toml_extended(doc, &TomlLimits::default()).expect("toml ext");
        assert_eq!(parsed.get("quoted.key"), Some(&TomlExtendedValue::Integer(42)));
        assert_eq!(parsed.get("multi"), Some(&TomlExtendedValue::String(alloc::string::String::from("line1\t\nline2"))));
        assert!(matches!(parsed.get("ratio"), Some(TomlExtendedValue::Float(v)) if (*v - 1.5).abs() < 1e-12));
        assert_eq!(parsed.get("hex"), Some(&TomlExtendedValue::Integer(255)));
        assert_eq!(parsed.get("created"), Some(&TomlExtendedValue::DateTime(alloc::string::String::from("2026-12-28T10:00:00Z"))));
        let Some(TomlExtendedValue::Array(servers)) = parsed.get("servers") else { panic!("expected [[servers]]"); };
        assert_eq!(servers.len(), 2);
        assert_eq!(parse_toml_extended("bad = 1234-xx-yy", &TomlLimits::default()), Err(CodecError::InvalidToml));
    }
}
