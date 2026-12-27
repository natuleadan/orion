//! Small pure helpers shared by the HTTP listener.

use orion_contracts::{DomainError, ErrorKind};

/// FNV-1a digest of method, path and body, for cache and routing keys.
pub fn fnv_digest(method: &str, path: &str, body: &[u8]) -> u64 {
    let mut acc = 0xcbf2_9ce4_8422_2325_u64;
    for byte in method.bytes().chain(path.bytes()).chain(body.iter().copied()) {
        acc ^= u64::from(byte);
        acc = acc.wrapping_mul(0x100_0000_01b3);
    }
    acc
}

/// Builds a `400 Bad Request` domain error with the given static message.
pub fn bad_request(message: &'static str) -> DomainError {
    DomainError::new(ErrorKind::BadRequest, "HTTP_BAD_REQUEST", message)
}

/// Builds a `431 Headers Too Large` domain error with the given static message.
pub fn headers_too_large(message: &'static str) -> DomainError {
    DomainError::new(ErrorKind::HeadersTooLarge, "HTTP_HEADERS_TOO_LARGE", message)
}

/// RFC 9110 `tchar` token character.
pub const fn is_tchar(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
        )
}

/// Decides whether a concrete request path satisfies a mux template.
pub fn pattern_matches(pattern: &str, path: &str) -> bool {
    let bare = path.split_once('?').map_or(path, |(head, _)| head);
    if pattern == bare {
        return true;
    }
    let mut pattern_segments = pattern.split('/');
    let mut path_segments = bare.split('/');
    loop {
        match (pattern_segments.next(), path_segments.next()) {
            (None, None) => return true,
            (Some(segment), Some(value)) => {
                let placeholder = segment.len() >= 2
                    && segment.starts_with('{')
                    && segment.ends_with('}');
                if !placeholder && segment != value {
                    return false;
                }
            }
            _ => return false,
        }
    }
}
