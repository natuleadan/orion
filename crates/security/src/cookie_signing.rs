//! HMAC-SHA256 signed cookies with key rotation and name-binding (`#![no_std]` + `alloc`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use orion_crypto::{ct_eq, hmac_sha256};

use crate::error::SecurityError;

const MAX_RETIRED_KEYS: usize = 7;
const COOKIE_MAC_CONTEXT: &[u8] = b"orion-cookie-v1\0";

/// Indicates whether a verified cookie was signed with the active key or a retired key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyRotationStatus {
    /// Signed with the current active key.
    Current,
    /// Verified with a retired key; caller should re-issue signed with the active key.
    NeedsResign,
}

/// Verified cookie value together with its key-rotation status.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct VerifiedCookie {
    /// Original unencoded cookie value.
    pub value: String,
    /// Whether the cookie should be re-signed under the active key.
    pub rotation: KeyRotationStatus,
}

/// Keyring signing cookies with HMAC-SHA256 over `domain || len(name) || name || value`.
#[derive(Clone)]
pub struct SignedCookieKeyring {
    active_id: String,
    active_key: [u8; 32],
    retired: Vec<(String, [u8; 32])>,
}

impl core::fmt::Debug for SignedCookieKeyring {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SignedCookieKeyring")
            .field("active_id", &self.active_id)
            .field("retired_count", &self.retired.len())
            .finish_non_exhaustive()
    }
}

impl SignedCookieKeyring {
    /// Creates a keyring with one active 32-byte key identified by `active_id`.
    #[must_use]
    pub fn new(active_id: impl Into<String>, active_key: [u8; 32]) -> Self {
        Self {
            active_id: sanitize_kid(&active_id.into()),
            active_key,
            retired: Vec::new(),
        }
    }

    /// Rotates to a new active key, moving the previous active key into the bounded retired list.
    #[must_use]
    pub fn rotate(mut self, next_id: impl Into<String>, next_key: [u8; 32]) -> Self {
        let prev_id = core::mem::replace(&mut self.active_id, sanitize_kid(&next_id.into()));
        let prev_key = core::mem::replace(&mut self.active_key, next_key);
        if self.retired.len() >= MAX_RETIRED_KEYS {
            let _ = self.retired.pop();
        }
        self.retired.insert(0, (prev_id, prev_key));
        self
    }

    /// Signs `(name, value)` into `v1.<kid>.<hex_mac>.<encoded_value>` binding the cookie name.
    #[must_use]
    pub fn sign(&self, name: &str, value: &str) -> String {
        let tag = compute_cookie_mac(&self.active_key, name, value);
        let hex_tag = encode_hex(&tag);
        let encoded = encode_cookie_value(value);
        format!("v1.{}.{hex_tag}.{encoded}", self.active_id)
    }

    /// Verifies a signed cookie token for `name` in constant time across active and retired keys.
    ///
    /// # Errors
    ///
    /// Returns [`SecurityError::InvalidCookieSignature`] if the token format, key id, or MAC is invalid.
    pub fn verify(&self, name: &str, signed: &str) -> Result<VerifiedCookie, SecurityError> {
        if signed.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b';') {
            return Err(SecurityError::InvalidCookieSignature);
        }
        let rest = signed.strip_prefix("v1.").ok_or(SecurityError::InvalidCookieSignature)?;
        let (kid, tail) = rest.split_once('.').ok_or(SecurityError::InvalidCookieSignature)?;
        let (hex_tag, encoded_value) = tail.split_once('.').ok_or(SecurityError::InvalidCookieSignature)?;
        let tag = decode_hex_32(hex_tag).ok_or(SecurityError::InvalidCookieSignature)?;
        let value = decode_cookie_value(encoded_value).ok_or(SecurityError::InvalidCookieSignature)?;
        if kid == self.active_id {
            let expected = compute_cookie_mac(&self.active_key, name, &value);
            if ct_eq(&tag, &expected) {
                return Ok(VerifiedCookie {
                    value,
                    rotation: KeyRotationStatus::Current,
                });
            }
            return Err(SecurityError::InvalidCookieSignature);
        }
        for (retired_id, retired_key) in &self.retired {
            if kid == retired_id {
                let expected = compute_cookie_mac(retired_key, name, &value);
                if ct_eq(&tag, &expected) {
                    return Ok(VerifiedCookie {
                        value,
                        rotation: KeyRotationStatus::NeedsResign,
                    });
                }
                return Err(SecurityError::InvalidCookieSignature);
            }
        }
        Err(SecurityError::InvalidCookieSignature)
    }
}

fn sanitize_kid(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'))
        .take(32)
        .collect();
    if cleaned.is_empty() {
        String::from("k0")
    } else {
        cleaned
    }
}

fn encode_cookie_value(raw: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        let safe = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~');
        if safe {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    out
}

fn decode_cookie_value(encoded: &str) -> Option<String> {
    let bytes = encoded.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = hex_nibble(bytes[i + 1])?;
            let lo = hex_nibble(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn compute_cookie_mac(key: &[u8; 32], name: &str, value: &str) -> [u8; 32] {
    let name_len = u32::try_from(name.len()).unwrap_or(u32::MAX).to_be_bytes();
    let mut msg = Vec::with_capacity(COOKIE_MAC_CONTEXT.len() + 4 + name.len() + 1 + value.len());
    msg.extend_from_slice(COOKIE_MAC_CONTEXT);
    msg.extend_from_slice(&name_len);
    msg.extend_from_slice(name.as_bytes());
    msg.push(0);
    msg.extend_from_slice(value.as_bytes());
    hmac_sha256(key, &msg)
}

fn encode_hex(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = [0_u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{KeyRotationStatus, SignedCookieKeyring};

    #[test]
    fn signs_binds_cookie_name_and_supports_key_rotation() {
        let kr1 = SignedCookieKeyring::new("k1", [0x11; 32]);
        let token = kr1.sign("session", "user-42");
        let ok = kr1.verify("session", &token).expect("valid signature");
        assert_eq!(ok.value, "user-42");
        assert_eq!(ok.rotation, KeyRotationStatus::Current);
        assert!(kr1.verify("other_cookie", &token).is_err(), "name transplant must fail");

        let kr2 = kr1.rotate("k2", [0x22; 32]);
        let rotated = kr2.verify("session", &token).expect("retired key still verifies");
        assert_eq!(rotated.value, "user-42");
        assert_eq!(rotated.rotation, KeyRotationStatus::NeedsResign);
        let fresh = kr2.sign("session", "user-42");
        assert_eq!(kr2.verify("session", &fresh).expect("fresh ok").rotation, KeyRotationStatus::Current);
    }
}
