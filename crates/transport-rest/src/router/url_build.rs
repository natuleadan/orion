//! URL building from route patterns and parameter substitution.

use std::collections::BTreeMap;

use super::pattern::split_pattern_segments;


/// Percent-encodes one substituted path component (unreserved bytes pass through).
fn encode_url_component(value: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0xF)]));
        }
    }
    out
}

fn push_url_component(out: &mut String, value: &str) {
    out.push_str(&encode_url_component(value));
}

fn push_url_wildcard(out: &mut String, value: &str) -> bool {
    let mut wrote = false;
    for piece in value.split('/').filter(|piece| !piece.is_empty()) {
        if wrote {
            out.push('/');
        }
        out.push_str(&encode_url_component(piece));
        wrote = true;
    }
    wrote
}

fn url_param_lookup<'v>(params: &'v BTreeMap<String, String>, name: &str) -> Option<&'v str> {
    match params.get(name) {
        Some(value) => Some(value.as_str()),
        None => params
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str()),
    }
}

fn url_capture_name(raw: &str) -> &str {
    let after = raw
        .strip_prefix("**")
        .or_else(|| raw.strip_prefix([':', '*']))
        .unwrap_or(raw);
    let after = after.strip_suffix('~').unwrap_or(after);
    after.split('{').next().unwrap_or(after)
}

/// Builds a URL from a route `pattern` and named `params`.
///
/// Optional whole segments (`:name~`, `*name~`, including constrained forms
/// like `:n{integer}~`) without a value are omitted. Returns `None` when a
/// required capture has no supplied value or supplies an empty one.
#[must_use]
pub fn build_route_url(pattern: &str, params: &BTreeMap<String, String>) -> Option<String> {
    let mut out = String::new();
    for raw in split_pattern_segments(pattern) {
        if let Some(stripped) = raw.strip_suffix('~')
            && (stripped.starts_with(':') || stripped.starts_with('*'))
            && stripped.len() > 1
        {
            let name = url_capture_name(stripped);
            if let Some(value) = url_param_lookup(params, name).filter(|value| !value.is_empty()) {
                out.push('/');
                if stripped.starts_with('*') {
                    let wrote = push_url_wildcard(&mut out, value);
                    if !wrote && out.ends_with('/') {
                        out.pop();
                    }
                } else {
                    push_url_component(&mut out, value);
                }
            }
            continue;
        }
        if raw.starts_with('*') {
            let name = url_capture_name(raw);
            let value = url_param_lookup(params, name)
                .or_else(|| url_param_lookup(params, "*"))
                .filter(|value| !value.is_empty())?;
            out.push('/');
            if !push_url_wildcard(&mut out, value) {
                return None;
            }
            continue;
        }
        out.push('/');
        let bytes = raw.as_bytes();
        let mut i = 0_usize;
        while i < bytes.len() {
            if bytes[i] == b':' {
                let start = i + 1;
                let mut end = start;
                while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                    end += 1;
                }
                if end > start {
                    let value = url_param_lookup(params, &raw[start..end]).filter(|value| !value.is_empty())?;
                    push_url_component(&mut out, value);
                    i = end;
                    if bytes.get(i) == Some(&b'{')
                        && let Some(close) = raw[i + 1..].find('}')
                    {
                        i += 2 + close;
                    }
                    continue;
                }
            }
            let ch_len = raw[i..].chars().next().map_or(1, char::len_utf8);
            out.push_str(&raw[i..i + ch_len]);
            i += ch_len;
        }
    }
    if out.is_empty() {
        out.push('/');
    }
    Some(out)
}
