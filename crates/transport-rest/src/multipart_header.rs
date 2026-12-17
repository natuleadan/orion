//! Bounded `multipart/form-data` part-header parsing and safety limits.

use crate::error::RestError;

/// Maximum bytes accepted for one part header block.
pub(crate) const MAX_PART_HEADER_BYTES: usize = 8 * 1024;

/// Maximum header lines accepted inside one part header block.
pub(crate) const MAX_PART_HEADER_LINES: usize = 32;

/// Maximum boundary length allowed by RFC 2046.
pub(crate) const MAX_BOUNDARY_BYTES: usize = 70;

const fn is_tchar(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
        )
}

/// Parses one bounded part header block into `(name, filename, content_type)`.
///
/// # Errors
///
/// Returns [`RestError::PayloadLimitExceeded`] when the block exceeds the byte or
/// line cap, or [`RestError::BadRequest`] on malformed/nested headers.
pub(crate) fn parse_part_header_block(
    raw: &[u8],
) -> Result<(String, Option<String>, Option<String>), RestError> {
    if raw.len() > MAX_PART_HEADER_BYTES {
        return Err(RestError::PayloadLimitExceeded);
    }
    let head = std::str::from_utf8(raw).map_err(|_err| RestError::BadRequest("invalid multipart header"))?;
    let mut name = None;
    let mut filename = None;
    let mut part_type = None;
    let mut seen_disposition = false;
    let mut lines = 0_usize;
    for line in head.split("\r\n") {
        if line.is_empty() {
            continue;
        }
        lines += 1;
        if lines > MAX_PART_HEADER_LINES {
            return Err(RestError::PayloadLimitExceeded);
        }
        let (key, val) = validate_line(line)?;
        match key.as_str() {
            "content-disposition" => {
                if seen_disposition {
                    return Err(RestError::BadRequest("duplicate content-disposition header"));
                }
                seen_disposition = true;
                for (pname, pval) in parse_parameters(&val)? {
                    match pname.as_str() {
                        "name" => {
                            if name.is_some() {
                                return Err(RestError::BadRequest("duplicate content-disposition name"));
                            }
                            name = Some(pval);
                        }
                        "filename" => {
                            if filename.is_some() {
                                return Err(RestError::BadRequest("duplicate content-disposition filename"));
                            }
                            filename = Some(pval);
                        }
                        _ => {}
                    }
                }
            }
            "content-type" => {
                if part_type.is_some() {
                    return Err(RestError::BadRequest("duplicate content-type header"));
                }
                if val
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase()
                    .starts_with("multipart/")
                {
                    return Err(RestError::BadRequest("nested multipart part rejected"));
                }
                part_type = Some(val);
            }
            _ => {}
        }
    }
    let Some(name) = name.filter(|value| !value.is_empty()) else {
        return Err(RestError::BadRequest("multipart part has no name"));
    };
    Ok((name, filename, part_type))
}

fn parse_parameters(value: &str) -> Result<Vec<(String, String)>, RestError> {
    let bytes = value.as_bytes();
    let mut index = 0_usize;
    while index < bytes.len() && bytes[index] != b';' {
        index += 1;
    }
    let mut params = Vec::new();
    while index < bytes.len() {
        index += 1;
        while index < bytes.len() && matches!(bytes[index], b' ' | b'\t') {
            index += 1;
        }
        if index == bytes.len() {
            break;
        }
        let name_start = index;
        while index < bytes.len() && is_tchar(bytes[index]) {
            index += 1;
        }
        if index == name_start {
            return Err(RestError::BadRequest("invalid multipart header"));
        }
        let name = value[name_start..index].to_ascii_lowercase();
        while index < bytes.len() && matches!(bytes[index], b' ' | b'\t') {
            index += 1;
        }
        if index == bytes.len() || bytes[index] != b'=' {
            return Err(RestError::BadRequest("invalid multipart header"));
        }
        index += 1;
        while index < bytes.len() && matches!(bytes[index], b' ' | b'\t') {
            index += 1;
        }
        let parsed = if index < bytes.len() && bytes[index] == b'"' {
            index += 1;
            let mut out = String::new();
            let mut closed = false;
            while index < bytes.len() {
                match bytes[index] {
                    b'"' => {
                        index += 1;
                        closed = true;
                        break;
                    }
                    b'\\' => {
                        index += 1;
                        let Some(ch) = value[index..].chars().next() else {
                            return Err(RestError::BadRequest("invalid multipart header"));
                        };
                        out.push(ch);
                        index += ch.len_utf8();
                    }
                    _ => {
                        let Some(ch) = value[index..].chars().next() else {
                            return Err(RestError::BadRequest("invalid multipart header"));
                        };
                        out.push(ch);
                        index += ch.len_utf8();
                    }
                }
            }
            if !closed {
                return Err(RestError::BadRequest("invalid multipart header"));
            }
            out
        } else {
            let value_start = index;
            while index < bytes.len() && is_tchar(bytes[index]) {
                index += 1;
            }
            if index == value_start {
                return Err(RestError::BadRequest("invalid multipart header"));
            }
            value[value_start..index].to_owned()
        };
        while index < bytes.len() && matches!(bytes[index], b' ' | b'\t') {
            index += 1;
        }
        if index < bytes.len() && bytes[index] != b';' {
            return Err(RestError::BadRequest("invalid multipart header"));
        }
        params.push((name, parsed));
    }
    Ok(params)
}

fn validate_line(line: &str) -> Result<(String, String), RestError> {
    let (name, value) = line
        .split_once(':')
        .ok_or(RestError::BadRequest("invalid multipart header"))?;
    if name.is_empty() || !name.bytes().all(is_tchar) {
        return Err(RestError::BadRequest("invalid multipart header"));
    }
    if value
        .bytes()
        .any(|byte| (byte < 0x20 && byte != b'\t') || byte == 0x7f)
    {
        return Err(RestError::BadRequest("invalid multipart header"));
    }
    let trimmed = value.trim_matches(|ch| ch == ' ' || ch == '\t');
    Ok((name.to_ascii_lowercase(), trimmed.to_owned()))
}
