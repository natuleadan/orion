//! Single canonical path representation for guard and skip-path decisions.

use alloc::string::String;
use alloc::vec::Vec;

use crate::error::SecurityError;

/// Decodes one percent-encoding pass and collapses path segments.
///
/// A literal `%25` is rejected before decoding: `/%252e%252e/x` would
/// otherwise decode to `/%2e%2e/x` (no literal `..`) and smuggle a second
/// decode layer downstream.
///
/// # Errors
///
/// Returns [`SecurityError::InvalidUrl`] on a literal `%25`, on invalid
/// percent-encoded UTF-8 sequences, or when the decoded path still contains
/// traversal, backslash or NUL bytes.
pub fn canonicalize_path(input: &str) -> Result<String, SecurityError> {
    if input
        .as_bytes()
        .windows(3)
        .any(|window| window == b"%25")
    {
        return Err(SecurityError::InvalidUrl);
    }
    let decoded = percent_decode_once(input)?;
    if decoded.contains("..") || decoded.contains('\\') || decoded.contains('\0') {
        return Err(SecurityError::InvalidUrl);
    }
    let mut out = String::from("/");
    let mut first = true;
    for segment in decoded.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if !first {
            out.push('/');
        }
        out.push_str(segment);
        first = false;
    }
    Ok(out)
}

fn percent_decode_once(input: &str) -> Result<String, SecurityError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && index + 2 < bytes.len()
            && let (Some(high), Some(low)) = (hex_value(bytes[index + 1]), hex_value(bytes[index + 2]))
        {
            out.push(high * 16 + low);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).map_err(|_err| SecurityError::InvalidUrl)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::canonicalize_path;

    #[test]
    fn encoded_admin_cannot_bypass_canonical_comparison() {
        assert_eq!(canonicalize_path("/%61dmin").expect("encoded"), "/admin");
        assert_eq!(canonicalize_path("/a/./b//c").expect("dots"), "/a/b/c");
        assert!(canonicalize_path("/%2e%2e/admin").is_err());
        assert!(canonicalize_path("/a\\b").is_err());
        assert!(canonicalize_path("/%252e%252e/x").is_err());
        assert!(canonicalize_path("/%2525252e").is_err());
        assert!(canonicalize_path("/static/%2541").is_err());
        assert!(canonicalize_path("/users/%ff").is_err(), "invalid utf-8 percent bytes are rejected");
        assert!(canonicalize_path("/users/%c3%28").is_err(), "truncated utf-8 sequence is rejected");
    }
}
