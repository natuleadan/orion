//! Strict `#![no_std]` JWT (`HS256`) issuer/verifier rejecting unsafe headers and confusion.

fn reject_unsafe_header(hdr: &BTreeMap<String, JsonValue>) -> Result<(), AccessFailure> {
    if hdr.contains_key("jku")
        || hdr.contains_key("x5u")
        || hdr.contains_key("jwk")
        || hdr.contains_key("crit")
    {
        return Err(AccessFailure::TokenAlgorithmRejected);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeMap;
    use alloc::string::String;

    use orion_codec::JsonValue;

    use super::reject_unsafe_header;
    use crate::error::AccessFailure;

    #[test]
    fn unsafe_header_guard_is_the_only_rejection_path() {
        let mut hdr = BTreeMap::new();
        hdr.insert(String::from("alg"), JsonValue::String(String::from("HS256")));
        assert_eq!(reject_unsafe_header(&hdr), Ok(()));
        for forbidden in ["jku", "x5u", "jwk", "crit"] {
            hdr.insert(String::from(forbidden), JsonValue::Bool(true));
            assert_eq!(
                reject_unsafe_header(&hdr),
                Err(AccessFailure::TokenAlgorithmRejected),
                "guard must reject {forbidden}"
            );
            hdr.remove(forbidden);
        }
    }
}

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use orion_codec::{JsonValue, parse_json, to_json_string};
use orion_crypto::{ct_eq, hmac_sha256};

use crate::error::AccessFailure;

/// Validated JWT claims.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenClaims {
 /// Subject (`sub`).
    pub sub: String,
 /// Token purpose (`"access"`, `"refresh"`, `"mfa"`).
    pub purpose: String,
 /// Issued-at Unix timestamp in seconds.
    pub iat: u64,
 /// Expiration Unix timestamp in seconds.
    pub exp: u64,
 /// Authentication timestamp in seconds for `RequireRecentAuth`.
    pub auth_time: u64,
}

/// Strict HS256 JWT issuer and verifier with key-id pinning.
#[derive(Clone)]
pub struct TokenIssuer {
    key_id: String,
    secret: Vec<u8>,
}

impl core::fmt::Debug for TokenIssuer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TokenIssuer")
            .field("key_id", &self.key_id)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl TokenIssuer {
 /// Creates a [`TokenIssuer`] bound to `key_id` and `secret`.
    pub fn new(key_id: impl Into<String>, secret: impl Into<Vec<u8>>) -> Self {
        Self {
            key_id: key_id.into(),
            secret: secret.into(),
        }
    }

 /// Issues a signed `HS256` JWT.
 ///
 /// # Errors
 ///
 /// Returns [`AccessFailure::InvalidToken`] if JSON serialization fails.
    pub fn issue(&self, claims: &TokenClaims) -> Result<String, AccessFailure> {
        let mut hdr = BTreeMap::new();
        hdr.insert(String::from("alg"), JsonValue::String(String::from("HS256")));
        hdr.insert(String::from("typ"), JsonValue::String(String::from("JWT")));
        hdr.insert(String::from("kid"), JsonValue::String(self.key_id.clone()));
        let hdr_json = to_json_string(&JsonValue::Object(hdr)).map_err(|_e| AccessFailure::InvalidToken)?;

        let mut pay = BTreeMap::new();
        pay.insert(String::from("sub"), JsonValue::String(claims.sub.clone()));
        pay.insert(String::from("purpose"), JsonValue::String(claims.purpose.clone()));
        pay.insert(
            String::from("iat"),
            JsonValue::Integer(i64::try_from(claims.iat).unwrap_or(i64::MAX)),
        );
        pay.insert(
            String::from("exp"),
            JsonValue::Integer(i64::try_from(claims.exp).unwrap_or(i64::MAX)),
        );
        pay.insert(
            String::from("auth_time"),
            JsonValue::Integer(i64::try_from(claims.auth_time).unwrap_or(i64::MAX)),
        );
        let pay_json = to_json_string(&JsonValue::Object(pay)).map_err(|_e| AccessFailure::InvalidToken)?;

        let mut signing_input = b64url_encode(hdr_json.as_bytes());
        signing_input.push('.');
        signing_input.push_str(&b64url_encode(pay_json.as_bytes()));
        let sig = hmac_sha256(&self.secret, signing_input.as_bytes());
        signing_input.push('.');
        signing_input.push_str(&b64url_encode(&sig));
        Ok(signing_input)
    }

 /// Verifies a JWT strictly: rejects `alg::none`, `jku`/`x5u`, `kid` mismatch,
 /// wrong `purpose`, and expired tokens.
 ///
 /// # Errors
 ///
 /// Returns [`AccessFailure`] on any header, signature, purpose, or expiration failure.
    pub fn verify(
        &self,
        token: &str,
        expected_purpose: &str,
        now_secs: u64,
    ) -> Result<TokenClaims, AccessFailure> {
        let mut parts = token.split('.');
        let hdr_b64 = parts.next().ok_or(AccessFailure::InvalidToken)?;
        let pay_b64 = parts.next().ok_or(AccessFailure::InvalidToken)?;
        let sig_b64 = parts.next().ok_or(AccessFailure::InvalidToken)?;
        if parts.next().is_some() {
            return Err(AccessFailure::InvalidToken);
        }

        let hdr_bytes = b64url_decode(hdr_b64)?;
        let hdr_str = core::str::from_utf8(&hdr_bytes).map_err(|_e| AccessFailure::InvalidToken)?;
        let JsonValue::Object(hdr) = parse_json(hdr_str).map_err(|_e| AccessFailure::InvalidToken)? else {
            return Err(AccessFailure::InvalidToken);
        };
        reject_unsafe_header(&hdr)?;
        match hdr.get("alg") {
            Some(JsonValue::String(alg)) if alg == "HS256" => {}
            _ => return Err(AccessFailure::TokenAlgorithmRejected),
        }
        match hdr.get("kid") {
            Some(JsonValue::String(kid)) if kid == &self.key_id => {}
            _ => return Err(AccessFailure::SignatureMismatch),
        }

        let sig_bytes = b64url_decode(sig_b64)?;
        let signing_input = alloc::format!("{hdr_b64}.{pay_b64}");
        let expected_sig = hmac_sha256(&self.secret, signing_input.as_bytes());
        if sig_bytes.len() != expected_sig.len() || !ct_eq(&sig_bytes, &expected_sig) {
            return Err(AccessFailure::SignatureMismatch);
        }

        let pay_bytes = b64url_decode(pay_b64)?;
        let pay_str = core::str::from_utf8(&pay_bytes).map_err(|_e| AccessFailure::InvalidToken)?;
        let JsonValue::Object(pay) = parse_json(pay_str).map_err(|_e| AccessFailure::InvalidToken)? else {
            return Err(AccessFailure::InvalidToken);
        };

        let sub = match pay.get("sub") {
            Some(JsonValue::String(s)) if !s.is_empty() => s.clone(),
            _ => return Err(AccessFailure::InvalidToken),
        };
        let purpose = match pay.get("purpose") {
            Some(JsonValue::String(p)) => p.clone(),
            _ => return Err(AccessFailure::InvalidToken),
        };
        if purpose != expected_purpose {
            return Err(AccessFailure::Forbidden);
        }
        let exp = extract_u64(&pay, "exp")?;
        if now_secs >= exp {
            return Err(AccessFailure::TokenExpired);
        }
        let iat = extract_u64(&pay, "iat").unwrap_or(0);
        let auth_time = extract_u64(&pay, "auth_time").unwrap_or(iat);

        Ok(TokenClaims {
            sub,
            purpose,
            iat,
            exp,
            auth_time,
        })
    }
}

/// Checks whether `claims.auth_time` satisfies a `RequireRecentAuth` window.
///
/// # Errors
///
/// Returns [`AccessFailure::RecentAuthRequired`] if authentication is too old.
pub const fn require_recent_auth(
    claims: &TokenClaims,
    now_secs: u64,
    max_age_secs: u64,
) -> Result<(), AccessFailure> {
    if now_secs.saturating_sub(claims.auth_time) > max_age_secs {
        return Err(AccessFailure::RecentAuthRequired);
    }
    Ok(())
}

fn extract_u64(map: &BTreeMap<String, JsonValue>, key: &str) -> Result<u64, AccessFailure> {
    match map.get(key) {
        Some(JsonValue::Integer(n)) => u64::try_from(*n).map_err(|_e| AccessFailure::InvalidToken),
        _ => Err(AccessFailure::InvalidToken),
    }
}

/// Encodes `input` as unpadded Base64url.
pub fn b64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut i = 0_usize;
    while i + 3 <= input.len() {
        let n = (u32::from(input[i]) << 16)
            | (u32::from(input[i + 1]) << 8)
            | u32::from(input[i + 2]);
        out.push(char::from(TABLE[usize::try_from((n >> 18) & 0x3f).unwrap_or(0)]));
        out.push(char::from(TABLE[usize::try_from((n >> 12) & 0x3f).unwrap_or(0)]));
        out.push(char::from(TABLE[usize::try_from((n >> 6) & 0x3f).unwrap_or(0)]));
        out.push(char::from(TABLE[usize::try_from(n & 0x3f).unwrap_or(0)]));
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = u32::from(input[i]) << 16;
        out.push(char::from(TABLE[usize::try_from((n >> 18) & 0x3f).unwrap_or(0)]));
        out.push(char::from(TABLE[usize::try_from((n >> 12) & 0x3f).unwrap_or(0)]));
    } else if rem == 2 {
        let n = (u32::from(input[i]) << 16) | (u32::from(input[i + 1]) << 8);
        out.push(char::from(TABLE[usize::try_from((n >> 18) & 0x3f).unwrap_or(0)]));
        out.push(char::from(TABLE[usize::try_from((n >> 12) & 0x3f).unwrap_or(0)]));
        out.push(char::from(TABLE[usize::try_from((n >> 6) & 0x3f).unwrap_or(0)]));
    }
    out
}

/// Decodes unpadded Base64url, rejecting non-canonical trailing bits.
///
/// # Errors
///
/// Returns [`AccessFailure::InvalidToken`] on invalid characters, lengths, or non-zero padding bits.
pub fn b64url_decode(input: &str) -> Result<Vec<u8>, AccessFailure> {
    if input.len() % 4 == 1 {
        return Err(AccessFailure::InvalidToken);
    }
    let mut out = Vec::with_capacity((input.len() * 3) / 4);
    let bytes = input.as_bytes();
    let mut idx = 0_usize;
    while idx < bytes.len() {
        let chunk_len = (bytes.len() - idx).min(4);
        let s0 = decode_b64_char(bytes[idx])?;
        let s1 = decode_b64_char(bytes[idx + 1])?;
        if chunk_len == 2 && (s1 & 0x0f) != 0 {
            return Err(AccessFailure::InvalidToken);
        }
        out.push((s0 << 2) | (s1 >> 4));
        if chunk_len >= 3 {
            let s2 = decode_b64_char(bytes[idx + 2])?;
            if chunk_len == 3 && (s2 & 0x03) != 0 {
                return Err(AccessFailure::InvalidToken);
            }
            out.push((s1 << 4) | (s2 >> 2));
            if chunk_len == 4 {
                let s3 = decode_b64_char(bytes[idx + 3])?;
                out.push((s2 << 6) | s3);
            }
        }
        idx += 4;
    }
    Ok(out)
}

const fn decode_b64_char(b: u8) -> Result<u8, AccessFailure> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'-' => Ok(62),
        b'_' => Ok(63),
        _ => Err(AccessFailure::InvalidToken),
    }
}

/// Fuzz-target entry helper for `fuzz_jwt_verify`.
pub fn fuzz_parse_jwt(data: &[u8]) {
    if let Ok(s) = core::str::from_utf8(data) {
        let issuer = TokenIssuer::new("k1", b"fuzz-secret".to_vec());
        let _ = issuer.verify(s, "access", 1_000);
    }
}
