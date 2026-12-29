//! Pre-decode JWT size bounds, JOSE header validation, `typ` normalization,
//! RFC 7519 §4.1.3 audience extraction, and RFC 7518 §3.2 HMAC key-length floors
//! (`#![no_std]` + `alloc`).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use orion_codec::{JsonValue, parse_json};

use crate::error::AccessFailure;
use crate::jwt::b64url_decode;
use crate::jwt_claims::{TokenClaims, as_u64, extract_u64};

/// Size caps checked ahead of Base64 or JSON decoding of compact JWT input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JwtLimits {
    /// Maximum total raw compact JWT length in bytes.
    pub token_byte_cap: usize,
    /// Maximum base64url-encoded JOSE header length in bytes.
    pub header_byte_cap: usize,
    /// Maximum base64url-encoded payload length in bytes.
    pub payload_byte_cap: usize,
    /// Maximum number of entries in an `aud` JSON array claim.
    pub audience_item_cap: usize,
}

impl Default for JwtLimits {
    fn default() -> Self {
        Self {
            token_byte_cap: 16_384,
            header_byte_cap: 4_096,
            payload_byte_cap: 16_384,
            audience_item_cap: 64,
        }
    }
}

impl JwtLimits {
    /// Validates raw compact JWT and segment lengths before any Base64 or JSON decoding.
    ///
    /// # Errors
    ///
    /// Returns [`AccessFailure::InvalidToken`] when any bound is exceeded.
    pub const fn check_segments(
        &self,
        token: &str,
        hdr_b64: &str,
        pay_b64: &str,
    ) -> Result<(), AccessFailure> {
        if token.len() > self.token_byte_cap
            || hdr_b64.len() > self.header_byte_cap
            || pay_b64.len() > self.payload_byte_cap
        {
            return Err(AccessFailure::InvalidToken);
        }
        Ok(())
    }
}

/// Minimum HMAC secret byte length required by RFC 7518 §3.2 for `alg`.
#[must_use]
pub fn min_hmac_secret_len(alg: &str) -> Option<usize> {
    match alg {
        "HS256" => Some(32),
        "HS384" => Some(48),
        "HS512" => Some(64),
        _ => None,
    }
}

/// Normalizes a JOSE `typ` header value per RFC 7519 §5.1 / RFC 8725 §3.11:
/// lowercases ASCII and strips a leading `application/` prefix when no other `/` exists.
#[must_use]
pub fn normalize_typ(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("application/")
        && !rest.contains('/')
    {
        return String::from(rest);
    }
    lower
}

pub(crate) fn reject_unsafe_header(hdr: &BTreeMap<String, JsonValue>) -> Result<(), AccessFailure> {
    if hdr.contains_key("jku")
        || hdr.contains_key("x5u")
        || hdr.contains_key("x5c")
        || hdr.contains_key("jwk")
        || hdr.contains_key("crit")
        || hdr.contains_key("b64")
        || hdr.contains_key("zip")
        || hdr.contains_key("enc")
    {
        return Err(AccessFailure::TokenAlgorithmRejected);
    }
    Ok(())
}

/// Returns `true` when `kid` uses only the safe alphabet (`[A-Za-z0-9_.-]`).
pub(crate) const fn is_valid_kid(kid: &str) -> bool {
    let bytes = kid.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let mut i = 0;
    while i < bytes.len() {
        let byte = bytes[i];
        let ok = matches!(
            byte,
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-'
        );
        if !ok {
            return false;
        }
        i += 1;
    }
    true
}

pub(crate) fn parse_and_validate_header(
    hdr_b64: &str,
    allowed_algs: &[&str],
) -> Result<(String, String), AccessFailure> {
    parse_and_validate_header_with_typ(hdr_b64, allowed_algs, None)
}

pub(crate) fn parse_and_validate_header_with_typ(
    hdr_b64: &str,
    allowed_algs: &[&str],
    required_typ: Option<&str>,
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
    if let Some(expected_typ) = required_typ {
        let Some(JsonValue::String(actual_typ)) = hdr.get("typ") else {
            return Err(AccessFailure::InvalidToken);
        };
        if normalize_typ(actual_typ) != normalize_typ(expected_typ) {
            return Err(AccessFailure::InvalidToken);
        }
    }
    match hdr.get("kid") {
        Some(JsonValue::String(kid)) if is_valid_kid(kid) => Ok((alg.clone(), kid.clone())),
        _ => Err(AccessFailure::SignatureMismatch),
    }
}

pub(crate) fn validate_claims_json(
    pay_str: &str,
    expected_purpose: &str,
    now_secs: u64,
    expected_issuer: Option<&str>,
    expected_audience: Option<&str>,
) -> Result<TokenClaims, AccessFailure> {
    validate_claims_json_with_policy(
        pay_str,
        expected_purpose,
        now_secs,
        expected_issuer,
        expected_audience,
        0,
        JwtLimits::default().audience_item_cap,
    )
}

pub(crate) fn validate_claims_json_with_policy(
    pay_str: &str,
    expected_purpose: &str,
    now_secs: u64,
    expected_issuer: Option<&str>,
    expected_audience: Option<&str>,
    leeway_secs: u64,
    audience_item_cap: usize,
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
    if now_secs >= exp.saturating_add(leeway_secs) {
        return Err(AccessFailure::TokenExpired);
    }
    let iat = extract_u64(&pay, "iat").unwrap_or(0);
    let auth_time = extract_u64(&pay, "auth_time").unwrap_or(iat);

    let iss = match pay.get("iss") {
        Some(JsonValue::String(value)) => Some(value.clone()),
        None => None,
        _ => return Err(AccessFailure::InvalidToken),
    };
    let (aud, all_audiences) = parse_audience_claim(&pay, audience_item_cap)?;
    let nbf = match pay.get("nbf") {
        Some(value) => Some(as_u64(value)?),
        None => None,
    };
    if nbf.is_some_and(|not_before| not_before > now_secs.saturating_add(leeway_secs)) {
        return Err(AccessFailure::InvalidToken);
    }
    if expected_issuer.is_some_and(|expected| iss.as_deref() != Some(expected)) {
        return Err(AccessFailure::InvalidToken);
    }
    if expected_audience.is_some_and(|expected| !all_audiences.iter().any(|a| a == expected)) {
        return Err(AccessFailure::InvalidToken);
    }

    let (tenant_id, roles) = crate::jwt_claims::parse_identity_claims(&pay)?;

    Ok(TokenClaims {
        sub,
        purpose,
        iat,
        exp,
        auth_time,
        iss,
        aud,
        nbf,
        tenant_id,
        roles,
    })
}

pub(crate) fn parse_audience_claim(
    pay: &BTreeMap<String, JsonValue>,
    max_entries: usize,
) -> Result<(Option<String>, Vec<String>), AccessFailure> {
    match pay.get("aud") {
        None => Ok((None, Vec::new())),
        Some(JsonValue::String(single)) => Ok((Some(single.clone()), alloc::vec![single.clone()])),
        Some(JsonValue::Array(items)) => {
            if items.is_empty() || items.len() > max_entries {
                return Err(AccessFailure::InvalidToken);
            }
            let mut all = Vec::with_capacity(items.len());
            for item in items {
                let JsonValue::String(entry) = item else {
                    return Err(AccessFailure::InvalidToken);
                };
                if entry.is_empty() {
                    return Err(AccessFailure::InvalidToken);
                }
                all.push(entry.clone());
            }
            let first = all.first().cloned();
            Ok((first, all))
        }
        _ => Err(AccessFailure::InvalidToken),
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::string::String;

    use super::{JwtLimits, min_hmac_secret_len, normalize_typ, validate_claims_json_with_policy};
    use crate::error::AccessFailure;
    use crate::jwt::{TokenClaims, TokenIssuer, b64url_encode};

    #[test]
    fn normalizes_typ_checks_hmac_floors_and_supports_audience_array_with_leeway() {
        assert_eq!(normalize_typ("application/at+jwt"), "at+jwt");
        assert_eq!(normalize_typ("JWT"), "jwt");
        assert_eq!(min_hmac_secret_len("HS256"), Some(32));
        assert_eq!(min_hmac_secret_len("HS384"), Some(48));
        assert_eq!(min_hmac_secret_len("HS512"), Some(64));
        assert!(JwtLimits::default().check_segments("a.b.c", "a", "b").is_ok());

        let pay = r#"{"sub":"u1","purpose":"access","exp":1000,"nbf":1005,"aud":["api","admin"]}"#;
        let claims = validate_claims_json_with_policy(pay, "access", 1002, None, Some("admin"), 5, 16)
            .expect("aud array + leeway");
        assert_eq!(claims.aud.as_deref(), Some("api"));
    }

    #[test]
    fn strict_issuer_headers_limits_leeway_typ_debug_and_sig_first_enforced() {
        assert!(TokenIssuer::new_strict("k1", &[1_u8; 31], "HS256").is_err());
        assert!(TokenIssuer::new_strict("k1", &[1_u8; 47], "HS384").is_err());
        assert!(TokenIssuer::new_strict("k1", &[1_u8; 63], "HS512").is_err());
        let issuer = TokenIssuer::new_strict("k1", &[7_u8; 32], "HS256")
            .expect("32B HS256")
            .with_leeway_secs(10)
            .with_required_typ("application/JWT");
        let dbg = format!("{issuer:?}");
        assert!(dbg.contains("[REDACTED]"));

        let claims = TokenClaims {
            sub: String::from("u1"),
            purpose: String::from("access"),
            iat: 100,
            exp: 200,
            auth_time: 100,
            nbf: Some(105),
            ..Default::default()
        };
        let tok = issuer.issue(&claims).expect("issue");
        assert!(issuer.verify(&tok, "access", 205).is_ok(), "within leeway");
        assert_eq!(issuer.verify(&tok, "access", 210), Err(AccessFailure::TokenExpired));

        let wrong_typ = issuer.clone().with_required_typ("at+jwt");
        assert_eq!(wrong_typ.verify(&tok, "access", 150), Err(AccessFailure::InvalidToken));

        let tight = issuer.clone().with_limits(JwtLimits {
            token_byte_cap: 16,
            ..JwtLimits::default()
        });
        assert_eq!(tight.verify(&tok, "access", 150), Err(AccessFailure::InvalidToken));

        // Forbidden JOSE header fields rejected before signature check.
        for bad_hdr in [
            r#"{"alg":"HS256","kid":"k1","x5c":["a"]}"#,
            r#"{"alg":"HS256","kid":"k1","b64":false}"#,
            r#"{"alg":"HS256","kid":"k1","zip":"DEF"}"#,
            r#"{"alg":"HS256","kid":"k1","enc":"A256GCM"}"#,
        ] {
            let crafted = format!("{}.{}.{}", b64url_encode(bad_hdr.as_bytes()), b64url_encode(b"{}"), b64url_encode(b"sig"));
            assert_eq!(
                issuer.verify(&crafted, "access", 150),
                Err(AccessFailure::TokenAlgorithmRejected)
            );
        }

        // Corrupt payload + bad signature must fail with SignatureMismatch (verify before payload decode).
        let ok_hdr = b64url_encode(br#"{"alg":"HS256","typ":"JWT","kid":"k1"}"#);
        let bad_sig_tok = format!("{ok_hdr}.!!!not-json!!!.{}", b64url_encode(&[0_u8; 32]));
        assert_eq!(
            issuer.verify(&bad_sig_tok, "access", 150),
            Err(AccessFailure::SignatureMismatch)
        );
    }
}
