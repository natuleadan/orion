//! Validated JWT claim set for the strict HS256 issuer and verifier.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use orion_codec::JsonValue;

use crate::error::AccessFailure;

/// Claims carried by an issued or verified JWT.
///
/// `iss`, `aud`, and `nbf` are optional: absent claims are accepted, while a
/// configured issuer/audience expectation rejects mismatches and a future
/// `nbf` is always rejected.
///
/// # Examples
///
/// ```
/// use orion_auth::TokenClaims;
///
/// let claims = TokenClaims {
///     sub: String::from("user"),
///     purpose: String::from("access"),
///     iat: 1_000,
///     exp: 2_000,
///     auth_time: 1_000,
///     ..Default::default()
/// };
/// assert_eq!(claims.sub, "user");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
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
    /// Optional issuer (`iss`).
    pub iss: Option<String>,
    /// Optional audience (`aud`).
    pub aud: Option<String>,
    /// Optional not-before timestamp in seconds (`nbf`).
    pub nbf: Option<u64>,
    /// Optional tenant identifier (`tenant_id`).
    pub tenant_id: Option<String>,
    /// Optional authorization roles (`roles`).
    pub roles: Vec<String>,
}

/// Parses optional `tenant_id` and `roles` claims from a JWT payload map.
pub(crate) fn parse_identity_claims(
    pay: &BTreeMap<String, JsonValue>,
) -> Result<(Option<String>, Vec<String>), AccessFailure> {
    let tenant_id = match pay.get("tenant_id") {
        Some(JsonValue::String(value)) if !value.is_empty() => Some(value.clone()),
        None | Some(JsonValue::Null) => None,
        _ => return Err(AccessFailure::InvalidToken),
    };
    let roles = match pay.get("roles") {
        Some(JsonValue::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let JsonValue::String(role) = item else {
                    return Err(AccessFailure::InvalidToken);
                };
                if !role.is_empty() {
                    out.push(role.clone());
                }
            }
            out
        }
        None | Some(JsonValue::Null) => Vec::new(),
        _ => return Err(AccessFailure::InvalidToken),
    };
    Ok((tenant_id, roles))
}

/// Serializes optional `tenant_id` and `roles` claims into a JWT payload map.
pub(crate) fn write_identity_claims(pay: &mut BTreeMap<String, JsonValue>, claims: &TokenClaims) {
    if let Some(ref tenant) = claims.tenant_id {
        pay.insert(String::from("tenant_id"), JsonValue::String(tenant.clone()));
    }
    if !claims.roles.is_empty() {
        let items = claims.roles.iter().cloned().map(JsonValue::String).collect();
        pay.insert(String::from("roles"), JsonValue::Array(items));
    }
}

pub(crate) fn extract_u64(map: &BTreeMap<String, JsonValue>, key: &str) -> Result<u64, AccessFailure> {
    match map.get(key) {
        Some(value) => as_u64(value),
        None => Err(AccessFailure::InvalidToken),
    }
}

pub(crate) fn as_u64(value: &JsonValue) -> Result<u64, AccessFailure> {
    match value {
        JsonValue::Integer(n) => u64::try_from(*n).map_err(|_e| AccessFailure::InvalidToken),
        JsonValue::RawNumber(lexeme) => lexeme.parse::<u64>().map_err(|_e| AccessFailure::InvalidToken),
        _ => Err(AccessFailure::InvalidToken),
    }
}

#[cfg(test)]
mod tests {
    use super::as_u64;
    use orion_codec::JsonValue;
    use std::string::String;

    #[test]
    fn as_u64_accepts_raw_number_above_i64() {
        let raw = JsonValue::RawNumber(String::from("18446744073709551615"));
        assert_eq!(as_u64(&raw), Ok(u64::MAX), "raw lexeme at u64 max extracts");
        let negative = JsonValue::RawNumber(String::from("-5"));
        assert!(as_u64(&negative).is_err(), "negative raw lexeme rejected for u64");
        assert_eq!(as_u64(&JsonValue::Integer(42)), Ok(42), "plain integer still extracts");
    }
}
