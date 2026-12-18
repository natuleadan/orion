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
    if already_canonical(input) {
        return Ok(String::from(input));
    }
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

/// True when the slow decode-and-collapse pass provably returns `input`
/// unchanged: rooted, no percent escapes, backslash or NUL, no traversal
/// or dot segment, and no trailing slash (except the root itself).
fn already_canonical(input: &str) -> bool {
    (input == "/" || (input.starts_with('/') && !input.ends_with('/')))
        && !input.contains('%')
        && !input.contains('\\')
        && !input.contains('\0')
        && !input.contains("..")
        && !input.contains("//")
        && !input.contains("/./")
        && !input.ends_with("/.")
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

    #[test]
    fn already_canonical_paths_pass_through_unchanged() {
        for path in ["/", "/health", "/users/42", "/a.b/c-d_e", "/x?y=1&z=2", "/seg..dots"] {
            let expected = if path == "/seg..dots" { None } else { Some(path) };
            match (canonicalize_path(path), expected) {
                (Ok(out), Some(want)) => assert_eq!(out, want, "path {path}"),
                (Err(_), None) => {}
                (out, want) => panic!("path {path}: got {out:?}, want {want:?}"),
            }
        }
        for path in ["/a/", "/a/./b", "/.", "/a/.", "//a", "/%61dmin"] {
            assert!(canonicalize_path(path).is_ok(), "slow path still resolves {path}");
        }
        assert!(canonicalize_path("/a\\b").is_err(), "backslash stays rejected: {path}", path = "/a\\b");
        assert_eq!(canonicalize_path("/a/").expect("trailing"), "/a");
        assert_eq!(canonicalize_path("/a/./b").expect("dot"), "/a/b");
        assert_eq!(canonicalize_path("//a//b").expect("empty segs"), "/a/b");
    }

    #[test]
    fn tricky_paths_match_the_slow_semantics() {
        let ok: [(&str, &str); 16] = [
            ("/", "/"),
            ("/a", "/a"),
            ("/a/", "/a"),
            ("/a//b", "/a/b"),
            ("//a", "/a"),
            ("///", "/"),
            ("/a/./b", "/a/b"),
            ("/a/.hidden", "/a/.hidden"),
            ("/a/hidden.", "/a/hidden."),
            ("/a/%2e/b", "/a/b"),
            ("/a%2fb", "/a/b"),
            ("/x?y=1//z", "/x?y=1/z"),
            ("/x?y=a/./b", "/x?y=a/b"),
            ("/seg.name/file.txt", "/seg.name/file.txt"),
            ("", "/"),
            ("/a/b/", "/a/b"),
        ];
        for (input, want) in ok {
            assert_eq!(canonicalize_path(input).expect("resolves"), want, "input {input}");
        }
        for input in ["/..", "/a/..", "/a../b", "/%2e%2e", "/a%5cb", "/a%00b", "/%252e", "/a\\b"] {
            assert!(canonicalize_path(input).is_err(), "rejected: {input}");
        }
    }
}
