//! Small pure helpers shared by the HTTP listener.

use orion_contracts::{DomainError, ErrorKind};

pub(crate) fn fnv_digest(method: &str, path: &str, body: &[u8]) -> u64 {
    let mut acc = 0xcbf2_9ce4_8422_2325_u64;
    for byte in method.bytes().chain(path.bytes()).chain(body.iter().copied()) {
        acc ^= u64::from(byte);
        acc = acc.wrapping_mul(0x100_0000_01b3);
    }
    acc
}

pub(crate) fn bad_request(message: &'static str) -> DomainError {
    DomainError::new(ErrorKind::InvalidInput, "HTTP_BAD_REQUEST", message)
}

/// Decides whether a concrete request path satisfies a mux template.
pub(crate) fn pattern_matches(pattern: &str, path: &str) -> bool {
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
