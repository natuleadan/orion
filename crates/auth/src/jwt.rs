//! Strict `#![no_std]` JWT (`HS256`/`HS384`/`HS512`) issuer/verifier rejecting unsafe headers and confusion.

pub(crate) fn reject_unsafe_header(hdr: &BTreeMap<String, JsonValue>) -> Result<(), AccessFailure> {
    if hdr.contains_key("jku")
        || hdr.contains_key("x5u")
        || hdr.contains_key("jwk")
        || hdr.contains_key("crit")
    {
        return Err(AccessFailure::TokenAlgorithmRejected);
    }
    Ok(())
}

/// Returns `true` when `kid` uses only the safe alphabet (`[A-Za-z0-9_.-]`).
///
/// Key IDs travel inside the unverified header, so hostile characters (path
/// separators, whitespace, control bytes) are rejected before any comparison.
pub(crate) const fn is_valid_kid(kid: &str) -> bool {
    let bytes = kid.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let mut i = 0;
    while i < bytes.len() {
        let byte = bytes[i];
        let ok = matches!(byte, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-');
        if !ok {
            return false;
        }
        i += 1;
    }
    true
}

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use orion_codec::{JsonValue, parse_json, to_json_string};
use orion_crypto::{ct_eq, hmac_sha256, hmac_sha384, hmac_sha512};

use crate::error::AccessFailure;
use crate::jwt_replay::{JwtReplay, replay_jwt};

pub use crate::jwt_claims::TokenClaims;

// Strict JOSE header policy shared by HMAC and asymmetric verification so the
// two paths cannot drift apart. Returns `(alg, kid)` from the unverified header.
pub(crate) fn parse_and_validate_header(
    hdr_b64: &str,
    allowed_algs: &[&str],
) -> Result<(String, String), AccessFailure> {
    let hdr_bytes = b64url_decode(hdr_b64)?;
    let hdr_str = core::str::from_utf8(&hdr_bytes).map_err(|_e| AccessFailure::InvalidToken)?;
    let JsonValue::Object(hdr) = parse_json(hdr_str).map_err(|_e| AccessFailure::InvalidToken)? else {
        return Err(AccessFailure::InvalidToken);
    };
    reject_unsafe_header(&hdr)?;
    let Some(JsonValue::String(alg)) = hdr.get("alg") else {
        return Err(AccessFailure::TokenAlgorithmRejected);
    };
    if !allowed_algs.contains(&alg.as_str()) {
        return Err(AccessFailure::TokenAlgorithmRejected);
    }
    match hdr.get("kid") {
        Some(JsonValue::String(kid)) if is_valid_kid(kid) => Ok((alg.clone(), kid.clone())),
        _ => Err(AccessFailure::SignatureMismatch),
    }
}

// Claim validation after signature verification, shared by both verifier paths.
pub(crate) fn validate_claims_json(
    pay_str: &str,
    expected_purpose: &str,
    now_secs: u64,
    expected_issuer: Option<&str>,
    expected_audience: Option<&str>,
) -> Result<TokenClaims, AccessFailure> {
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

    let iss = match pay.get("iss") {
        Some(JsonValue::String(value)) => Some(value.clone()),
        None => None,
        _ => return Err(AccessFailure::InvalidToken),
    };
    let aud = match pay.get("aud") {
        Some(JsonValue::String(value)) => Some(value.clone()),
        None => None,
        _ => return Err(AccessFailure::InvalidToken),
    };
    let nbf = match pay.get("nbf") {
        Some(value) => Some(as_u64(value)?),
        None => None,
    };
    if nbf.is_some_and(|not_before| not_before > now_secs) {
        return Err(AccessFailure::InvalidToken);
    }
    if expected_issuer.is_some_and(|expected| iss.as_deref() != Some(expected)) {
        return Err(AccessFailure::InvalidToken);
    }
    if expected_audience.is_some_and(|expected| aud.as_deref() != Some(expected)) {
        return Err(AccessFailure::InvalidToken);
    }

    Ok(TokenClaims {
        sub,
        purpose,
        iat,
        exp,
        auth_time,
        iss,
        aud,
        nbf,
    })
}

pub(crate) fn extract_u64(map: &BTreeMap<String, JsonValue>, key: &str) -> Result<u64, AccessFailure> {
    match map.get(key) {
        Some(JsonValue::Integer(n)) => u64::try_from(*n).map_err(|_e| AccessFailure::InvalidToken),
        _ => Err(AccessFailure::InvalidToken),
    }
}

pub(crate) fn as_u64(value: &JsonValue) -> Result<u64, AccessFailure> {
    match value {
        JsonValue::Integer(n) => u64::try_from(*n).map_err(|_e| AccessFailure::InvalidToken),
        _ => Err(AccessFailure::InvalidToken),
    }
}

/// Computes the HMAC tag for `alg` (`HS256`/`HS384`/`HS512`).
///
/// Callers gate `alg` first (`issue_with_alg`/`verify_with_alg` reject other
/// names); the fallback arm is unreachable through the public API.
fn mac_for_alg(secret: &[u8], alg: &str, input: &[u8]) -> Vec<u8> {
    match alg {
        "HS384" => hmac_sha384(secret, input).to_vec(),
        "HS512" => hmac_sha512(secret, input).to_vec(),
        _ => hmac_sha256(secret, input).to_vec(),
    }
}

/// Strict HS256/HS384/HS512 JWT issuer and verifier with key-id pinning.
#[derive(Clone)]
pub struct TokenIssuer {
    key_id: String,
    secret: Vec<u8>,
    expected_issuer: Option<String>,
    expected_audience: Option<String>,
}

impl core::fmt::Debug for TokenIssuer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TokenIssuer")
            .field("key_id", &self.key_id)
            .field("secret", &"[REDACTED]")
            .field("expected_issuer", &self.expected_issuer)
            .field("expected_audience", &self.expected_audience)
            .finish()
    }
}

impl TokenIssuer {
 /// Creates a [`TokenIssuer`] bound to `key_id` and `secret`.
    pub fn new(key_id: impl Into<String>, secret: impl Into<Vec<u8>>) -> Self {
        Self {
            key_id: key_id.into(),
            secret: secret.into(),
            expected_issuer: None,
            expected_audience: None,
        }
    }

    /// Requires `iss` to equal `issuer` during verification.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_auth::TokenIssuer;
    ///
    /// let issuer = TokenIssuer::new("k1", b"secret".to_vec()).with_expected_issuer("orion");
    /// assert!(issuer.verify("bad", "access", 1_000).is_err());
    /// ```
    #[must_use]
    pub fn with_expected_issuer(mut self, issuer: impl Into<String>) -> Self {
        self.expected_issuer = Some(issuer.into());
        self
    }

    /// Requires `aud` to equal `audience` during verification.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_auth::TokenIssuer;
    ///
    /// let issuer = TokenIssuer::new("k1", b"secret".to_vec()).with_expected_audience("api");
    /// assert!(issuer.verify("bad", "access", 1_000).is_err());
    /// ```
    #[must_use]
    pub fn with_expected_audience(mut self, audience: impl Into<String>) -> Self {
        self.expected_audience = Some(audience.into());
        self
    }

 /// Issues a signed `HS256` JWT.
 ///
 /// # Errors
 ///
 /// Returns [`AccessFailure::InvalidToken`] if JSON serialization fails.
    pub fn issue(&self, claims: &TokenClaims) -> Result<String, AccessFailure> {
        self.issue_with_alg(claims, "HS256")
    }
 /// Issues a signed `HS384` JWT.
 ///
 /// # Errors
 ///
 /// Returns [`AccessFailure::InvalidToken`] if JSON serialization fails.
    pub fn issue_hs384(&self, claims: &TokenClaims) -> Result<String, AccessFailure> {
        self.issue_with_alg(claims, "HS384")
    }
 /// Issues a signed `HS512` JWT.
 ///
 /// # Errors
 ///
 /// Returns [`AccessFailure::InvalidToken`] if JSON serialization fails.
    pub fn issue_hs512(&self, claims: &TokenClaims) -> Result<String, AccessFailure> {
        self.issue_with_alg(claims, "HS512")
    }
 /// Issues a signed JWT with the given `HS256`/`HS384`/`HS512` algorithm.
 ///
 /// # Errors
 ///
 /// Returns [`AccessFailure::TokenAlgorithmRejected`] for other algorithms or
 /// [`AccessFailure::InvalidToken`] if JSON serialization fails.
    pub fn issue_with_alg(&self, claims: &TokenClaims, alg: &str) -> Result<String, AccessFailure> {
        if !matches!(alg, "HS256" | "HS384" | "HS512") {
            return Err(AccessFailure::TokenAlgorithmRejected);
        }
        let mut hdr = BTreeMap::new();
        hdr.insert(String::from("alg"), JsonValue::String(String::from(alg)));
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
        if let Some(ref issuer) = claims.iss {
            pay.insert(String::from("iss"), JsonValue::String(issuer.clone()));
        }
        if let Some(ref audience) = claims.aud {
            pay.insert(String::from("aud"), JsonValue::String(audience.clone()));
        }
        if let Some(not_before) = claims.nbf {
            pay.insert(
                String::from("nbf"),
                JsonValue::Integer(i64::try_from(not_before).unwrap_or(i64::MAX)),
            );
        }
        let pay_json = to_json_string(&JsonValue::Object(pay)).map_err(|_e| AccessFailure::InvalidToken)?;
        let mut signing_input = b64url_encode(hdr_json.as_bytes());
        signing_input.push('.');
        signing_input.push_str(&b64url_encode(pay_json.as_bytes()));
        let sig = mac_for_alg(&self.secret, alg, signing_input.as_bytes());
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
        self.verify_with_alg(token, expected_purpose, now_secs, "HS256")
    }
 /// Verifies a JWT pinned to `HS384`.
 ///
 /// # Errors
 ///
 /// Returns [`AccessFailure`] on any header, signature, purpose, or expiration failure.
    pub fn verify_hs384(
        &self,
        token: &str,
        expected_purpose: &str,
        now_secs: u64,
    ) -> Result<TokenClaims, AccessFailure> {
        self.verify_with_alg(token, expected_purpose, now_secs, "HS384")
    }
 /// Verifies a JWT pinned to `HS512`.
 ///
 /// # Errors
 ///
 /// Returns [`AccessFailure`] on any header, signature, purpose, or expiration failure.
    pub fn verify_hs512(
        &self,
        token: &str,
        expected_purpose: &str,
        now_secs: u64,
    ) -> Result<TokenClaims, AccessFailure> {
        self.verify_with_alg(token, expected_purpose, now_secs, "HS512")
    }
 /// Verifies a JWT strictly against the expected `HS256`/`HS384`/`HS512` algorithm.
 ///
 /// # Errors
 ///
 /// Returns [`AccessFailure`] on any header, signature, purpose, or expiration failure.
    pub fn verify_with_alg(
        &self,
        token: &str,
        expected_purpose: &str,
        now_secs: u64,
        expected_alg: &str,
    ) -> Result<TokenClaims, AccessFailure> {
        if !matches!(expected_alg, "HS256" | "HS384" | "HS512") {
            return Err(AccessFailure::TokenAlgorithmRejected);
        }
        let mut parts = token.split('.');
        let hdr_b64 = parts.next().ok_or(AccessFailure::InvalidToken)?;
        let pay_b64 = parts.next().ok_or(AccessFailure::InvalidToken)?;
        let sig_b64 = parts.next().ok_or(AccessFailure::InvalidToken)?;
        if parts.next().is_some() {
            return Err(AccessFailure::InvalidToken);
        }
        let (_alg, kid) = parse_and_validate_header(hdr_b64, &[expected_alg])?;
        if kid != self.key_id {
            return Err(AccessFailure::SignatureMismatch);
        }
        let sig_bytes = b64url_decode(sig_b64)?;
        let signing_input = alloc::format!("{hdr_b64}.{pay_b64}");
        let expected_sig = mac_for_alg(&self.secret, expected_alg, signing_input.as_bytes());
        if sig_bytes.len() != expected_sig.len() || !ct_eq(&sig_bytes, &expected_sig) {
            return Err(AccessFailure::SignatureMismatch);
        }
        let pay_bytes = b64url_decode(pay_b64)?;
        let pay_str = core::str::from_utf8(&pay_bytes).map_err(|_e| AccessFailure::InvalidToken)?;
        validate_claims_json(
            pay_str,
            expected_purpose,
            now_secs,
            self.expected_issuer.as_deref(),
            self.expected_audience.as_deref(),
        )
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
/// Requires a fresh multi-factor step-up: `purpose` must be `"mfa"` and `auth_time` recent.
///
/// Sensitive flows call this after [`require_recent_auth`] passed for a login
/// token, demanding a dedicated MFA step-up token instead.
///
/// # Errors
///
/// Returns [`AccessFailure::Forbidden`] when the token purpose is not `"mfa"`;
/// returns [`AccessFailure::RecentAuthRequired`] when the step-up is stale.
pub fn require_mfa_verified(
    claims: &TokenClaims,
    now_secs: u64,
    max_age_secs: u64,
) -> Result<(), AccessFailure> {
    if claims.purpose != "mfa" {
        return Err(AccessFailure::Forbidden);
    }
    require_recent_auth(claims, now_secs, max_age_secs)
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
///
/// Returns the observable replay outcome so frozen seeds can assert behavior.
#[must_use]
pub fn fuzz_parse_jwt(data: &[u8]) -> Option<JwtReplay> {
    replay_jwt(data)
}
