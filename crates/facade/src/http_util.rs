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
