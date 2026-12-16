//! HMAC-authenticated opaque cursors for bounded pagination.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use orion_contracts::{DomainError, ErrorKind};
use orion_crypto::{hmac_sha256, verify_hmac_sha256};

use crate::query::MAX_QUERY_LIMIT;

/// Cursor-based pagination request bounded by [`MAX_QUERY_LIMIT`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct CursorRequest {
    /// Maximum rows per page (`<= MAX_QUERY_LIMIT`).
    pub limit: u32,
    /// Optional HMAC-authenticated opaque cursor token.
    pub cursor: Option<String>,
}

impl CursorRequest {
    /// Creates a bounded [`CursorRequest`].
    #[must_use]
    pub fn new(limit: u32, cursor: Option<String>) -> Self {
        Self {
            limit: limit.min(MAX_QUERY_LIMIT),
            cursor,
        }
    }

    /// Returns the effective clamped limit (`<= MAX_QUERY_LIMIT`).
    #[must_use]
    pub fn effective_limit(&self) -> u32 {
        self.limit.min(MAX_QUERY_LIMIT)
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn decode_hex(hex: &str) -> Result<Vec<u8>, DomainError> {
    if !hex.len().is_multiple_of(2) {
        return Err(invalid_token("malformed cursor token"));
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().as_chunks::<2>().0 {
        if !pair.iter().all(u8::is_ascii_hexdigit) {
            return Err(invalid_token("malformed cursor token"));
        }
        let text = core::str::from_utf8(pair).map_err(|_e| invalid_token("malformed cursor token"))?;
        let byte = u8::from_str_radix(text, 16).map_err(|_e| invalid_token("malformed cursor token"))?;
        out.push(byte);
    }
    Ok(out)
}

fn invalid_token(message: &'static str) -> DomainError {
    DomainError::new(ErrorKind::InvalidInput, "ORION_DATA_CURSOR_INVALID", message)
}

/// Domain separator for cursor MACs, preventing cross-context token reuse.
const CURSOR_MAC_DOMAIN: &[u8] = b"orion:cursor:v1\0";
/// Maximum accepted length of an encoded cursor token.
const MAX_CURSOR_TOKEN_BYTES: usize = 4_096;

fn cursor_mac_message(payload: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(CURSOR_MAC_DOMAIN.len() + payload.len());
    message.extend_from_slice(CURSOR_MAC_DOMAIN);
    message.extend_from_slice(payload);
    message
}

/// Signs an opaque pagination cursor payload using HMAC-SHA256 (`<payload_hex>.<tag_hex>`).
#[must_use]
pub fn sign_cursor(key: &[u8], payload: &[u8]) -> String {
    let tag = hmac_sha256(key, &cursor_mac_message(payload));
    format!("{}.{}", encode_hex(payload), encode_hex(&tag))
}

/// Verifies an HMAC-SHA256 signed cursor token and returns the decoded payload.
///
/// # Errors
/// Returns [`DomainError`] (`InvalidInput`) if the token format or MAC verification fails.
pub fn verify_cursor(key: &[u8], token: &str) -> Result<Vec<u8>, DomainError> {
    if token.len() > MAX_CURSOR_TOKEN_BYTES {
        return Err(invalid_token("cursor token exceeds maximum length"));
    }
    let Some((payload_hex, tag_hex)) = token.split_once('.') else {
        return Err(invalid_token("cursor missing MAC separator"));
    };
    let canonical = |part: &str| {
        part.bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    };
    if !canonical(payload_hex) || !canonical(tag_hex) {
        return Err(invalid_token("cursor token is not canonical lowercase hex"));
    }
    let payload = decode_hex(payload_hex)?;
    let tag_bytes = decode_hex(tag_hex)?;
    let tag: [u8; 32] = tag_bytes
        .try_into()
        .map_err(|_e| invalid_token("invalid cursor MAC length"))?;
    if !verify_hmac_sha256(key, &cursor_mac_message(&payload), &tag) {
        return Err(DomainError::new(
            ErrorKind::InvalidInput,
            "ORION_DATA_CURSOR_TAMPERED",
            "cursor MAC verification failed",
        ));
    }
    Ok(payload)
}
