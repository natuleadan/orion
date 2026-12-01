//! HMAC-signed asset URLs with explicit expiry and constant-time verification.

use std::fmt::Write as _;

use orion_contracts::{DomainError, ErrorKind};
use orion_crypto::{hmac_sha256, verify_hmac_sha256};

use crate::error::RestError;

/// Largest accepted presign lifetime in milliseconds (24 hours).
///
/// # Examples
///
/// ```
/// use orion_transport_rest::presign::MAX_PRESIGN_TTL_MS;
///
/// assert_eq!(MAX_PRESIGN_TTL_MS, 86_400_000);
/// ```
pub const MAX_PRESIGN_TTL_MS: u64 = 86_400_000;

/// Signed URL parameters returned to callers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresignedUrl {
 /// Complete URL with expiry and signature query parameters.
    pub url: String,
 /// Absolute expiry timestamp in milliseconds.
    pub expires_at_ms: u64,
}

/// Creates a signed URL for an asset key.
///
/// # Errors
///
/// Returns [`RestError::BadRequest`] when the key is not a valid asset key.
pub fn presign_asset_url(
    key: &str,
    base_url: &str,
    secret: &[u8],
    ttl_ms: u64,
    now_ms: u64,
) -> Result<PresignedUrl, RestError> {
    let Some(clean) = crate::extract::sanitize_asset_key(key) else {
        return Err(RestError::BadRequest("invalid asset key"));
    };
    let expires_at_ms = now_ms.saturating_add(ttl_ms.min(MAX_PRESIGN_TTL_MS));
    let message = canonical_message(&clean, expires_at_ms);
    let tag = hmac_sha256(secret, message.as_bytes());
    Ok(PresignedUrl {
        url: format!(
            "{base_url}/{}?expires={expires_at_ms}&sig={}",
            encode_segment(&clean),
            hex(&tag)
        ),
        expires_at_ms,
    })
}

/// Verifies a signed asset URL before serving it.
///
/// # Errors
///
/// Returns [`RestError::BadRequest`] on malformed signatures and
/// [`RestError::NotFound`] when the signature is stale or invalid.
pub fn verify_asset_signature(
    key: &str,
    expires_at_ms: u64,
    signature: &str,
    secret: &[u8],
    now_ms: u64,
) -> Result<(), RestError> {
    let Some(clean) = crate::extract::sanitize_asset_key(key) else {
        return Err(RestError::BadRequest("invalid asset key"));
    };
    if signature.len() != 64 {
        return Err(RestError::BadRequest("invalid signature length"));
    }
    let mut tag = [0_u8; 32];
    for (index, chunk) in signature.as_bytes().chunks_exact(2).enumerate() {
        let Ok(hi) = hex_value(chunk[0]) else {
            return Err(RestError::BadRequest("invalid signature encoding"));
        };
        let Ok(lo) = hex_value(chunk[1]) else {
            return Err(RestError::BadRequest("invalid signature encoding"));
        };
        tag[index] = (hi << 4) | lo;
    }
    let message = canonical_message(&clean, expires_at_ms);
    if now_ms >= expires_at_ms || !verify_hmac_sha256(secret, message.as_bytes(), &tag) {
        return Err(RestError::NotFound);
    }
    Ok(())
}

/// Deterministic fuzz entry for signed URL generation and verification.
pub fn fuzz_parse_presign(data: &[u8]) {
    let key = String::from_utf8_lossy(data);
    if let Ok(signed) = presign_asset_url(&key, "https://cdn.example.com", b"key", 60_000, 1_000) {
        let _ = verify_asset_signature(
            &key,
            signed.expires_at_ms,
            &"00".repeat(32),
            b"key",
            2_000,
        );
    }
}

fn encode_segment(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'/' | b'~' => {
                out.push(char::from(byte));
            }
            _ => {
                let _ = write!(out, "%{byte:02X}");
            }
        }
    }
    out
}

fn canonical_message(key: &str, expires_at_ms: u64) -> String {
    format!("orion-asset-v1\n{key}\n{expires_at_ms}")
}

fn hex(bytes: &[u8; 32]) -> String {
    const TABLE: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for byte in bytes {
        out.push(char::from(TABLE[usize::from(byte >> 4)]));
        out.push(char::from(TABLE[usize::from(byte & 0x0f)]));
    }
    out
}

fn hex_value(byte: u8) -> Result<u8, DomainError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(DomainError::new(
            ErrorKind::InvalidInput,
            "PRESIGN_HEX",
            "invalid signature encoding",
        )),
    }
}
