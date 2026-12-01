//! Ordered `AuthRouter`, `PasswordHasher`, TOTP replay store, refresh rotation, and bulk revocation.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use orion_crypto::{ct_eq, hmac_sha256};

use crate::error::AccessFailure;
use crate::jwt::{TokenClaims, TokenIssuer};

/// Credential extraction source in priority order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CredentialSource {
 /// `Authorization: Bearer <jwt>`
    Bearer,
 /// `Cookie` session/refresh token
    Cookie,
 /// `X-API-Key` secret
    ApiKey,
 /// `X-Internal-Token` service-to-service secret
    InternalToken,
 /// `Authorization: Basic <base64>` (handled only by [`AuthRouter::authenticate_basic`])
    Basic,
}

/// Authenticated principal returned by [`AuthRouter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthPrincipal {
 /// Subject identifier.
    pub subject_id: String,
 /// Tenant identifier when bound.
    pub tenant_id: Option<String>,
 /// Source that satisfied authentication.
    pub source: CredentialSource,
 /// Whether CSRF verification is required for state-changing requests.
    pub requires_csrf: bool,
}

/// Ordered multi-scheme authentication router that short-circuits on the first valid scheme.
#[derive(Debug, Clone)]
pub struct AuthRouter {
    order: Vec<CredentialSource>,
    internal_tokens: Vec<String>,
    api_keys: BTreeMap<String, String>,
    issuer: Option<TokenIssuer>,
    tokens_valid_after: BTreeMap<String, u64>,
    basic_users: BTreeMap<String, String>,
}

impl AuthRouter {
 /// Creates an [`AuthRouter`] with an explicit scheme priority list.
    pub fn new(order: Vec<CredentialSource>) -> Self {
        Self {
            order,
            internal_tokens: Vec::new(),
            api_keys: BTreeMap::new(),
            issuer: None,
            tokens_valid_after: BTreeMap::new(),
            basic_users: BTreeMap::new(),
        }
    }

    /// Registers Basic credentials; passwords are compared in constant time.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_auth::{CredentialSource, AuthRouter};
    ///
    /// let router = AuthRouter::new(vec![CredentialSource::Basic])
    ///     .with_basic_user("user", "pass");
    /// assert!(router.authenticate_basic(Some("Basic dXNlcjpwYXNz")).is_ok());
    /// ```
    #[must_use]
    pub fn with_basic_user(mut self, user: &str, password: &str) -> Self {
        self.basic_users
            .insert(String::from(user), String::from(password));
        self
    }

    /// Authenticates an RFC 7617 Basic header in constant time.
    ///
    /// # Errors
    ///
    /// Returns [`AccessFailure::Unauthorized`] if the header is absent or invalid.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_auth::{CredentialSource, AuthRouter};
    ///
    /// let router = AuthRouter::new(vec![CredentialSource::Basic])
    ///     .with_basic_user("user", "pass");
    /// assert!(router.authenticate_basic(Some("Basic dXNlcjpwYXNz")).is_ok());
    /// ```
    pub fn authenticate_basic(&self, header: Option<&str>) -> Result<AuthPrincipal, AccessFailure> {
        let header = header.ok_or(AccessFailure::Unauthorized)?;
        let (user, _password) = crate::basic::parse_basic_header(header)?;
        let stored = self
            .basic_users
            .get(&user)
            .ok_or(AccessFailure::Unauthorized)?;
        crate::basic::authenticate_basic_credentials(Some(header), &user, stored)?;
        Ok(AuthPrincipal {
            subject_id: user,
            tenant_id: None,
            source: CredentialSource::Basic,
            requires_csrf: true,
        })
    }

 /// Registers a non-empty `X-Internal-Token` secret.
 ///
 /// # Errors
 ///
 /// Returns [`AccessFailure::Unauthorized`] if `secret` is empty.
    pub fn add_internal_token(&mut self, secret: impl Into<String>) -> Result<(), AccessFailure> {
        let s = secret.into();
        if s.is_empty() {
            return Err(AccessFailure::Unauthorized);
        }
        self.internal_tokens.push(s);
        Ok(())
    }

 /// Registers a non-empty API key bound to a subject.
 ///
 /// # Errors
 ///
 /// Returns [`AccessFailure::Unauthorized`] if `key` is empty.
    pub fn add_api_key(&mut self, key: impl Into<String>, subject: impl Into<String>) -> Result<(), AccessFailure> {
        let k = key.into();
        if k.is_empty() {
            return Err(AccessFailure::Unauthorized);
        }
        self.api_keys.insert(k, subject.into());
        Ok(())
    }

 /// Attaches a [`TokenIssuer`] for `Bearer` / `Cookie` JWT verification.
    #[must_use]
    pub fn with_issuer(mut self, issuer: TokenIssuer) -> Self {
        self.issuer = Some(issuer);
        self
    }

 /// Revokes all JWTs issued before `not_before_unix` for `subject_id` (e.g. password reset).
    pub fn revoke_tokens_before(&mut self, subject_id: impl Into<String>, not_before_unix: u64) {
        self.tokens_valid_after.insert(subject_id.into(), not_before_unix);
    }

 /// Evaluates supplied credentials in priority order and short-circuits on first valid scheme.
 ///
 /// # Errors
 ///
 /// Returns [`AccessFailure`] if no scheme succeeds or if a presented token is invalid/revoked.
    pub fn authenticate(
        &self,
        bearer: Option<&str>,
        cookie: Option<&str>,
        api_key: Option<&str>,
        internal_token: Option<&str>,
        now_unix: u64,
    ) -> Result<AuthPrincipal, AccessFailure> {
        for source in &self.order {
            match source {
                CredentialSource::InternalToken => {
                    if let Some(tok) = internal_token
                        && !tok.is_empty()
                        && self.internal_tokens.iter().any(|s| ct_eq(s.as_bytes(), tok.as_bytes()))
                    {
                        return Ok(AuthPrincipal {
                            subject_id: String::from("internal-service"),
                            tenant_id: None,
                            source: CredentialSource::InternalToken,
                            requires_csrf: false,
                        });
                    }
                }
                // Basic is intentionally not handled here: use `authenticate_basic`.
                CredentialSource::Basic => {}
                CredentialSource::ApiKey => {
                    if let Some(key) = api_key
                        && !key.is_empty()
                        && let Some((stored, subj)) = self
                            .api_keys
                            .iter()
                            .find(|(k, _)| ct_eq(k.as_bytes(), key.as_bytes()))
                    {
                        let _ = stored;
                        return Ok(AuthPrincipal {
                            subject_id: subj.clone(),
                            tenant_id: None,
                            source: CredentialSource::ApiKey,
                            requires_csrf: false,
                        });
                    }
                }
                CredentialSource::Bearer => {
                    if let Some(jwt) = bearer
                        && !jwt.is_empty()
                        && let Some(ref issuer) = self.issuer
                    {
                        let claims = self.verify_non_revoked(issuer, jwt, now_unix)?;
                        return Ok(AuthPrincipal {
                            subject_id: claims.sub,
                            tenant_id: None,
                            source: CredentialSource::Bearer,
                            requires_csrf: false,
                        });
                    }
                }
                CredentialSource::Cookie => {
                    if let Some(jwt) = cookie
                        && !jwt.is_empty()
                        && let Some(ref issuer) = self.issuer
                    {
                        let claims = self.verify_non_revoked(issuer, jwt, now_unix)?;
                        return Ok(AuthPrincipal {
                            subject_id: claims.sub,
                            tenant_id: None,
                            source: CredentialSource::Cookie,
                            requires_csrf: true,
                        });
                    }
                }
            }
        }
        Err(AccessFailure::Unauthorized)
    }

    fn verify_non_revoked(
        &self,
        issuer: &TokenIssuer,
        jwt: &str,
        now_unix: u64,
    ) -> Result<TokenClaims, AccessFailure> {
        let claims = issuer.verify(jwt, "access", now_unix)?;
        if let Some(&min_iat) = self.tokens_valid_after.get(&claims.sub)
            && claims.iat < min_iat
        {
            return Err(AccessFailure::TokenExpired);
        }
        Ok(claims)
    }
}

/// Port for external password hashing (e.g. Argon2id) with rehash and anti-enumeration hooks.
pub trait PasswordHasher: Send + Sync {
 /// Verifies `password` against `encoded_hash`, returning `(valid, needs_rehash)`.
    fn verify(&self, password: &str, encoded_hash: &str) -> (bool, bool);

 /// Executes a constant-cost dummy hash when an account does not exist to prevent timing enumeration.
    fn dummy_verify(&self, password: &str);
}

/// Atomic TOTP step replay guard preventing concurrent TOCTOU reuse.
pub trait TotpReplayStore: Send + Sync {
 /// Claims `(subject_id, step)` atomically, returning `Err(AccessFailure::ReplayDetected)` if already used.
 ///
 /// # Errors
 ///
 /// Returns [`AccessFailure::ReplayDetected`] if the step was already claimed.
    fn claim_step(&mut self, subject_id: &str, step: u64) -> Result<(), AccessFailure>;
}

/// In-memory [`TotpReplayStore`] with single-use backup code tracking.
#[derive(Debug, Default, Clone)]
pub struct InMemoryTotpReplayStore {
    last_step: BTreeMap<String, u64>,
    backup_hashes: BTreeMap<String, Vec<[u8; 32]>>,
}

impl InMemoryTotpReplayStore {
 /// Registers single-use backup codes for `subject_id` (stored as HMAC-SHA256 digests).
    pub fn register_backup_codes(&mut self, subject_id: impl Into<String>, pepper: &[u8], codes: &[&str]) {
        let hashes = codes.iter().map(|c| hmac_sha256(pepper, c.as_bytes())).collect();
        self.backup_hashes.insert(subject_id.into(), hashes);
    }

 /// Consumes a single-use backup code for `subject_id` in constant time.
 ///
 /// # Errors
 ///
 /// Returns [`AccessFailure::Unauthorized`] if no matching unused backup code exists.
    pub fn consume_backup_code(&mut self, subject_id: &str, pepper: &[u8], code: &str) -> Result<(), AccessFailure> {
        let Some(list) = self.backup_hashes.get_mut(subject_id) else {
            return Err(AccessFailure::Unauthorized);
        };
        let target = hmac_sha256(pepper, code.as_bytes());
        if let Some(pos) = list.iter().position(|h| ct_eq(h, &target)) {
            list.swap_remove(pos);
            Ok(())
        } else {
            Err(AccessFailure::Unauthorized)
        }
    }
}

impl TotpReplayStore for InMemoryTotpReplayStore {
    fn claim_step(&mut self, subject_id: &str, step: u64) -> Result<(), AccessFailure> {
        if let Some(&prev) = self.last_step.get(subject_id)
            && step <= prev
        {
            return Err(AccessFailure::ReplayDetected);
        }
        self.last_step.insert(subject_id.to_string(), step);
        Ok(())
    }
}

/// Refresh token family tracker revoking the entire family on reuse detection.
#[derive(Debug, Default, Clone)]
pub struct RefreshFamilyStore {
    families: BTreeMap<String, RefreshFamilyState>,
}

#[derive(Debug, Clone)]
struct RefreshFamilyState {
    subject_id: String,
    active_jti: String,
    revoked: bool,
}

impl RefreshFamilyStore {
 /// Creates a new refresh token family.
    pub fn create_family(&mut self, family_id: impl Into<String>, subject_id: impl Into<String>, jti: impl Into<String>) {
        self.families.insert(
            family_id.into(),
            RefreshFamilyState {
                subject_id: subject_id.into(),
                active_jti: jti.into(),
                revoked: false,
            },
        );
    }

 /// Rotates `presented_jti` to `next_jti`, revoking the whole family if reuse is detected.
 ///
 /// # Errors
 ///
 /// Returns [`AccessFailure::ReplayDetected`] if the token was already rotated or the family is revoked.
    pub fn rotate(
        &mut self,
        family_id: &str,
        presented_jti: &str,
        next_jti: impl Into<String>,
    ) -> Result<String, AccessFailure> {
        let Some(state) = self.families.get_mut(family_id) else {
            return Err(AccessFailure::Unauthorized);
        };
        if state.revoked || !ct_eq(state.active_jti.as_bytes(), presented_jti.as_bytes()) {
            state.revoked = true;
            return Err(AccessFailure::ReplayDetected);
        }
        state.active_jti = next_jti.into();
        Ok(state.subject_id.clone())
    }
}
