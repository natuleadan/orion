//! Strict `#![no_std]` JWT (`HS256`/`HS384`/`HS512`) issuer/verifier rejecting unsafe headers and confusion.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use orion_codec::{JsonValue, to_json_string};
use orion_crypto::{SecretBox, ct_eq, hmac_sha256, hmac_sha384, hmac_sha512};

use crate::error::AccessFailure;
use crate::jwt_policy::{
    JwtLimits, min_hmac_secret_len, parse_and_validate_header_with_typ,
    validate_claims_json_with_policy,
};
use crate::jwt_replay::{JwtReplay, replay_jwt};

pub use crate::jwt_claims::TokenClaims;
pub(crate) use crate::jwt_policy::{parse_and_validate_header, validate_claims_json};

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

/// Strict HS256/HS384/HS512 JWT issuer and verifier with key-id pinning
/// and zeroizing secret storage.
pub struct TokenIssuer {
    key_id: String,
    secret: SecretBox,
    previous_secret: Option<(SecretBox, u64)>,
    expected_issuer: Option<String>,
    expected_audience: Option<String>,
    leeway_secs: u64,
    required_typ: Option<String>,
    limits: JwtLimits,
}

impl Clone for TokenIssuer {
    fn clone(&self) -> Self {
        Self {
            key_id: self.key_id.clone(),
            secret: self.secret.with_exposed(SecretBox::from_slice),
            previous_secret: self
                .previous_secret
                .as_ref()
                .map(|(sec, exp)| (sec.with_exposed(SecretBox::from_slice), *exp)),
            expected_issuer: self.expected_issuer.clone(),
            expected_audience: self.expected_audience.clone(),
            leeway_secs: self.leeway_secs,
            required_typ: self.required_typ.clone(),
            limits: self.limits,
        }
    }
}

impl core::fmt::Debug for TokenIssuer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TokenIssuer")
            .field("key_id", &self.key_id)
            .field("secret", &"[REDACTED]")
            .field("previous_secret", &self.previous_secret.as_ref().map(|(_, exp)| exp))
            .field("expected_issuer", &self.expected_issuer)
            .field("expected_audience", &self.expected_audience)
            .field("leeway_secs", &self.leeway_secs)
            .field("required_typ", &self.required_typ)
            .field("limits", &self.limits)
            .finish()
    }
}

impl TokenIssuer {
 /// Creates a [`TokenIssuer`] bound to `key_id` and `secret`.
    pub fn new(key_id: impl Into<String>, secret: impl Into<Vec<u8>>) -> Self {
        let mut raw = secret.into();
        let boxed = SecretBox::from_slice(&raw);
        raw.fill(0);
        core::hint::black_box(&raw);
        Self {
            key_id: key_id.into(),
            secret: boxed,
            previous_secret: None,
            expected_issuer: None,
            expected_audience: None,
            leeway_secs: 0,
            required_typ: None,
            limits: JwtLimits::default(),
        }
    }

    /// Creates a [`TokenIssuer`] enforcing RFC 7518 §3.2 minimum HMAC key
    /// lengths (`HS256` >= 32 B, `HS384` >= 48 B, `HS512` >= 64 B).
    ///
    /// # Errors
    ///
    /// Returns [`AccessFailure::TokenAlgorithmRejected`] for unsupported algorithms
    /// or [`AccessFailure::InvalidToken`] when `secret` is shorter than the floor.
    pub fn new_strict(
        key_id: impl Into<String>,
        secret: &[u8],
        alg: &str,
    ) -> Result<Self, AccessFailure> {
        let min_len = min_hmac_secret_len(alg).ok_or(AccessFailure::TokenAlgorithmRejected)?;
        if secret.len() < min_len {
            return Err(AccessFailure::InvalidToken);
        }
        Ok(Self {
            key_id: key_id.into(),
            secret: SecretBox::from_slice(secret),
            previous_secret: None,
            expected_issuer: None,
            expected_audience: None,
            leeway_secs: 0,
            required_typ: None,
            limits: JwtLimits::default(),
        })
    }

    /// Configures clock skew leeway in seconds for `exp` and `nbf`.
    #[must_use]
    pub const fn with_leeway_secs(mut self, leeway_secs: u64) -> Self {
        self.leeway_secs = leeway_secs;
        self
    }

    /// Requires the JOSE `typ` header to match `required_typ` after RFC 8725 normalization.
    #[must_use]
    pub fn with_required_typ(mut self, required_typ: impl Into<String>) -> Self {
        self.required_typ = Some(required_typ.into());
        self
    }

    /// Overrides the pre-decode [`JwtLimits`] enforced during verification.
    #[must_use]
    pub const fn with_limits(mut self, limits: JwtLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Configures a previous secret valid until `grace_until_secs` (rotation window).
    ///
    /// Tokens signed with the previous secret verify while
    /// `now_secs < grace_until_secs` (same boundary rule as `exp`); the
    /// active secret always verifies. The previous secret shares this
    /// issuer `kid`: per-kid rotation needs a keyring instead.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_auth::TokenIssuer;
    ///
    /// let issuer = TokenIssuer::new("k1", b"new".to_vec())
    ///     .with_previous_secret(b"old".to_vec(), 2_000);
    /// assert!(issuer.verify("bad", "access", 1_000).is_err());
    /// ```
    #[must_use]
    pub fn with_previous_secret(mut self, secret: impl Into<Vec<u8>>, grace_until_secs: u64) -> Self {
        let mut raw = secret.into();
        let boxed = SecretBox::from_slice(&raw);
        raw.fill(0);
        core::hint::black_box(&raw);
        self.previous_secret = Some((boxed, grace_until_secs));
        self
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
        crate::jwt_claims::write_identity_claims(&mut pay, claims);
        let pay_json = to_json_string(&JsonValue::Object(pay)).map_err(|_e| AccessFailure::InvalidToken)?;
        let mut signing_input = b64url_encode(hdr_json.as_bytes());
        signing_input.push('.');
        signing_input.push_str(&b64url_encode(pay_json.as_bytes()));
        let sig = self
            .secret
            .with_exposed(|sec| mac_for_alg(sec, alg, signing_input.as_bytes()));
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
        self.limits.check_segments(token, hdr_b64, pay_b64)?;
        let (_alg, kid) = parse_and_validate_header_with_typ(
            hdr_b64,
            &[expected_alg],
            self.required_typ.as_deref(),
        )?;
        if kid != self.key_id {
            return Err(AccessFailure::SignatureMismatch);
        }
        let sig_bytes = b64url_decode(sig_b64)?;
        let signing_input = &token[..hdr_b64.len() + 1 + pay_b64.len()];
        let matches_secret = |secret: &SecretBox| {
            secret.with_exposed(|sec| {
                let expected_sig = mac_for_alg(sec, expected_alg, signing_input.as_bytes());
                sig_bytes.len() == expected_sig.len() && ct_eq(&sig_bytes, &expected_sig)
            })
        };
        let grace_valid = self
            .previous_secret
            .as_ref()
            .is_some_and(|(_, grace_until)| now_secs < *grace_until);
        let matches_active = matches_secret(&self.secret);
        let matches_previous = self
            .previous_secret
            .as_ref()
            .is_some_and(|(previous, _)| matches_secret(previous));
        let verified = matches_active || (grace_valid && matches_previous);
        if !verified {
            return Err(AccessFailure::SignatureMismatch);
        }
        let pay_bytes = b64url_decode(pay_b64)?;
        let pay_str = core::str::from_utf8(&pay_bytes).map_err(|_e| AccessFailure::InvalidToken)?;
        validate_claims_json_with_policy(
            pay_str,
            expected_purpose,
            now_secs,
            self.expected_issuer.as_deref(),
            self.expected_audience.as_deref(),
            self.leeway_secs,
            self.limits.audience_item_cap,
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

#[path = "jwt_b64.rs"]
mod b64_impl;

pub use b64_impl::{b64url_decode, b64url_encode, fuzz_parse_jwt};
