//! Ordered `AuthRouter` with API keys, tickets, cookies, and bulk revocation.

#[path = "tenant.rs"]
pub mod tenant;

pub use tenant::{TenantGuard, TenantId, TENANT_HEADER};

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use orion_contracts::PeerCredentials;
use orion_crypto::sha256;

use crate::api_keys::KeyRecord;
use crate::error::AccessFailure;
use crate::jwt::{TokenClaims, TokenIssuer, b64url_decode, b64url_encode};
use crate::revocation::{InMemoryRevocationList, TokenRevocationPort};

/// Maximum ticket lifetime in seconds: query tickets above it are rejected.
pub const MAX_TICKET_LIFETIME_SECS: u64 = 300;

/// Digests a credential secret for storage and lookup; secrets stay unretained.
pub(crate) fn secret_digest(secret: &str) -> [u8; 32] { sha256(secret.as_bytes()) }

/// AEAD cookie envelope configuration with a plaintext allowlist.
#[derive(Debug, Clone)]
pub struct CookieAead {
    key_id: u32,
    key: orion_crypto::SecretBytes<32>,
    except: Vec<String>,
}

impl CookieAead {
    /// Creates an envelope config; `except` names stay raw JWT (e.g. `csrf_token`).
    pub fn new(key_id: u32, key: [u8; 32], except: &[&str]) -> Self {
        Self {
            key_id,
            key: orion_crypto::SecretBytes::new(key),
            except: except.iter().map(|name| String::from(*name)).collect(),
        }
    }
}

/// Credential extraction source in priority order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CredentialSource {
 /// `Authorization: Bearer <jwt>`
    Bearer,
 /// `Cookie` session/refresh token
    Cookie,
 /// URL query ticket (`purpose = "ticket"`, short-lived only, off unless listed)
    Query,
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
 /// Assigned authorization roles.
    pub roles: Vec<String>,
 /// Source that satisfied authentication.
    pub source: CredentialSource,
 /// Whether CSRF verification is required for state-changing requests.
    pub requires_csrf: bool,
}

/// Ordered multi-scheme authentication router that short-circuits on the first valid scheme.
///
/// Credential digests are never printed by `Debug`; logs must not carry them
/// either, since fast unsalted digests of low-entropy passwords crack offline.
/// Lookup is by digest map access, not a constant-time scan over secrets.
#[derive(Clone)]
pub struct AuthRouter {
    order: Vec<CredentialSource>,
    internal_tokens: BTreeMap<[u8; 32], KeyRecord>,
    pub(crate) api_keys: BTreeMap<[u8; 32], KeyRecord>,
    issuer: Option<TokenIssuer>,
    pub(crate) tokens_valid_after: BTreeMap<String, u64>,
    basic_users: BTreeMap<String, [u8; 32]>,
    one_time: Option<InMemoryRevocationList>,
    cookie_aead: Option<CookieAead>,
    expected_peer: Option<PeerCredentials>,
    tenant_guard: TenantGuard,
    #[cfg(target_has_atomic = "ptr")]
    pub(crate) asymmetric: Option<alloc::sync::Arc<dyn crate::asymmetric_jwt::AsymmetricBearerVerifier>>,
}

impl core::fmt::Debug for AuthRouter {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AuthRouter")
            .field("schemes", &self.order.len())
            .field("internal_tokens", &self.internal_tokens.len())
            .field("api_keys", &self.api_keys.len())
            .field("basic_users", &self.basic_users.len())
            .field("issuer_configured", &self.issuer.is_some())
            .field("encrypted_cookies", &self.cookie_aead.is_some())
            .field("peer_bound", &self.expected_peer.is_some())
            .finish_non_exhaustive()
    }
}

impl AuthRouter {
 /// Creates an [`AuthRouter`] with an explicit scheme priority list.
    pub fn new(order: Vec<CredentialSource>) -> Self {
        Self {
            order,
            internal_tokens: BTreeMap::new(),
            api_keys: BTreeMap::new(),
            issuer: None,
            tokens_valid_after: BTreeMap::new(),
            basic_users: BTreeMap::new(),
            one_time: None,
            cookie_aead: None,
            expected_peer: None,
            tenant_guard: TenantGuard::default(),
            #[cfg(target_has_atomic = "ptr")]
            asymmetric: None,
        }
    }

    /// Registers Basic credentials; only password digests are retained.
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
            .insert(String::from(user), secret_digest(password));
        self
    }

    /// Authenticates an RFC 7617 Basic header in constant time.
    ///
    /// # Errors
    ///
    /// Returns [`AccessFailure::Unauthorized`] if the header is absent or invalid.
    pub fn authenticate_basic(&self, header: Option<&str>) -> Result<AuthPrincipal, AccessFailure> {
        let header = header.ok_or(AccessFailure::Unauthorized)?;
        let (user, _password) = crate::basic::parse_basic_header(header)?;
        let stored = self.basic_users.get(&user).ok_or(AccessFailure::Unauthorized)?;
        crate::basic::authenticate_basic_credentials_hashed(Some(header), &user, stored)?;
        Ok(AuthPrincipal {
            subject_id: user,
            tenant_id: None,
            roles: Vec::new(),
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
        self.internal_tokens.insert(secret_digest(&s), KeyRecord::new("internal-service"));
        Ok(())
    }

 /// Registers a rotation `X-Internal-Token` valid while `now <= grace_until`.
 ///
 /// # Errors
 ///
 /// Returns [`AccessFailure::Unauthorized`] if `secret` is empty.
    pub fn add_internal_token_with_grace(
        &mut self,
        secret: impl Into<String>,
        grace_until: u64,
    ) -> Result<(), AccessFailure> {
        let s = secret.into();
        if s.is_empty() {
            return Err(AccessFailure::Unauthorized);
        }
        self.internal_tokens
            .insert(secret_digest(&s), KeyRecord::with_grace("internal-service", grace_until));
        Ok(())
    }

 /// Revokes one `X-Internal-Token`, leaving all others untouched.
    pub fn revoke_internal_token(&mut self, secret: &str) -> bool {
        self.internal_tokens.remove(&secret_digest(secret)).is_some()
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

 /// Attaches the one-time store that makes `magic_link` tokens single-use.
 #[must_use]
    pub fn with_one_time_store(mut self, store: InMemoryRevocationList) -> Self {
        self.one_time = Some(store);
        self
    }

 /// Pins the expected socket peer (mTLS/UDS channel binding).
 ///
 /// [`check_peer`](Self::check_peer) then only accepts that exact identity.
 #[must_use]
    pub const fn with_expected_peer(mut self, peer: PeerCredentials) -> Self {
        self.expected_peer = Some(peer);
        self
    }

 /// Returns the issuer and revocation floors used by MFA step-up checks.
    pub(crate) fn step_up_context(&self) -> (Option<&TokenIssuer>, &BTreeMap<String, u64>) {
        (self.issuer.as_ref(), &self.tokens_valid_after)
    }

 /// Checks presented socket credentials against the pinned peer identity.
 ///
 /// Integer fields compare in constant time; without a pinned peer every
 /// presentation fails closed.
 ///
 /// # Errors
 ///
 /// Returns [`AccessFailure::Unauthorized`] on any mismatch or without binding.
    pub fn check_peer(&self, presented: &PeerCredentials) -> Result<(), AccessFailure> {
        match self.expected_peer {
            Some(expected)
                if expected.uid == presented.uid
                    && expected.gid == presented.gid
                    && expected.pid == presented.pid =>
            {
                Ok(())
            }
            _ => Err(AccessFailure::Unauthorized),
        }
    }

 /// Enables AEAD cookie envelopes; `except` names stay raw JWT.
 ///
 /// Once enabled, non-excepted cookies must carry `v1.` envelopes; anything
 /// else fails closed.
 #[must_use]
    pub fn with_encrypted_cookies(mut self, key_id: u32, key: [u8; 32], except: &[&str]) -> Self {
        self.cookie_aead = Some(CookieAead::new(key_id, key, except));
        self
    }

 /// Seals `jwt` for `name` into a `v1.` transport envelope (for issuers/tests).
 ///
 /// Returns `None` without an envelope config or on seal failure.
 #[must_use]
    pub fn seal_cookie(&self, name: &str, jwt: &str, nonce: &[u8; 24]) -> Option<String> {
        let aead = self.cookie_aead.as_ref()?;
        let cipher = orion_crypto::AeadCipher::new(aead.key_id, aead.key.clone());
        let envelope = cipher.seal_v1(nonce, name.as_bytes(), jwt.as_bytes()).ok()?;
        let mut out = String::from("v1.");
        out.push_str(&b64url_encode(&envelope));
        Some(out)
    }

 /// Authenticates a single-use `magic_link` JWT, consuming it atomically.
 ///
 /// Without a configured store every magic token fails closed; the first
 /// presentation succeeds and any replay reports [`AccessFailure::ReplayDetected`].
 ///
 /// # Errors
 ///
 /// Returns [`AccessFailure`] when the token is invalid, unknown, replayed, or expired.
    pub fn authenticate_magic_link(&mut self, jwt: &str, now_unix: u64) -> Result<AuthPrincipal, AccessFailure> {
        let Some(ref issuer) = self.issuer else {
            return Err(AccessFailure::Unauthorized);
        };
        let claims = issuer.verify(jwt, "magic_link", now_unix)?;
        let Some(ref mut store) = self.one_time else {
            return Err(AccessFailure::Unauthorized);
        };
        let now_ms = now_unix.saturating_mul(1_000);
        let expires_ms = claims.exp.saturating_mul(1_000);
        store.consume_single_use(jwt, expires_ms, now_ms)?;
        Ok(AuthPrincipal {
            subject_id: claims.sub,
            tenant_id: claims.tenant_id,
            roles: claims.roles,
            source: CredentialSource::Bearer,
            requires_csrf: true,
        })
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
        query: Option<&str>,
        now_unix: u64,
    ) -> Result<AuthPrincipal, AccessFailure> {
        self.authenticate_with_basic(bearer, cookie, api_key, internal_token, query, None, now_unix)
    }

    /// Like [`Self::authenticate`], additionally evaluating an RFC 7617 `Basic`
    /// header when [`CredentialSource::Basic`] is listed in the scheme order.
    ///
    /// # Errors
    ///
    /// Returns [`AccessFailure`] if no scheme succeeds or a presented token is invalid.
    #[expect(clippy::too_many_arguments, reason = "one slot per credential kind keeps extraction explicit")]
    pub fn authenticate_with_basic(
        &self,
        bearer: Option<&str>,
        cookie: Option<&str>,
        api_key: Option<&str>,
        internal_token: Option<&str>,
        query: Option<&str>,
        basic: Option<&str>,
        now_unix: u64,
    ) -> Result<AuthPrincipal, AccessFailure> {
        for source in &self.order {
            #[cfg(target_has_atomic = "ptr")]
            if *source == CredentialSource::Bearer
                && let Some(found) = bearer.and_then(|jwt| self.authenticate_asymmetric(jwt, now_unix))
            {
                return found;
            }
            match source {
                CredentialSource::InternalToken => {
                    if let Some(tok) = internal_token
                        && !tok.is_empty()
                        && let Some(record) = self.internal_tokens.get(&secret_digest(tok))
                        && record.is_live(now_unix)
                    {
                        return Ok(AuthPrincipal {
                            subject_id: String::from(record.subject()),
                            tenant_id: record.tenant_id().map(String::from),
                            roles: record.roles().to_vec(),
                            source: CredentialSource::InternalToken,
                            requires_csrf: false,
                        });
                    }
                }
                CredentialSource::Basic => {
                    if basic.is_some() {
                        return self.authenticate_basic(basic);
                    }
                }
                CredentialSource::ApiKey => {
                    if let Some(key) = api_key
                        && !key.is_empty()
                        && let Some(record) = self.api_keys.get(&secret_digest(key))
                        && record.is_live(now_unix)
                    {
                        return Ok(AuthPrincipal {
                            subject_id: String::from(record.subject()),
                            tenant_id: record.tenant_id().map(String::from),
                            roles: record.roles().to_vec(),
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
                            tenant_id: claims.tenant_id,
                            roles: claims.roles,
                            source: CredentialSource::Bearer,
                            requires_csrf: false,
                        });
                    }
                }
                CredentialSource::Cookie => {
                    if let Some(header) = cookie
                        && !header.is_empty()
                        && let Some(ref issuer) = self.issuer
                        && let Some(jwt) = self.open_cookie(header)
                        && !jwt.is_empty()
                    {
                        let claims = self.verify_non_revoked(issuer, &jwt, now_unix)?;
                        return Ok(AuthPrincipal {
                            subject_id: claims.sub,
                            tenant_id: claims.tenant_id,
                            roles: claims.roles,
                            source: CredentialSource::Cookie,
                            requires_csrf: true,
                        });
                    }
                }
                CredentialSource::Query => {
                    if let Some(ticket) = query
                        && !ticket.is_empty()
                        && let Some(ref issuer) = self.issuer
                        && let Some(claims) = self.verify_ticket(issuer, ticket, now_unix)
                    {
                        return Ok(AuthPrincipal {
                            subject_id: claims.sub,
                            tenant_id: claims.tenant_id,
                            roles: claims.roles,
                            source: CredentialSource::Query,
                            requires_csrf: true,
                        });
                    }
                }
            }
        }
        Err(AccessFailure::Unauthorized)
    }

    fn verify_non_revoked(&self, issuer: &TokenIssuer, jwt: &str, now_unix: u64) -> Result<TokenClaims, AccessFailure> {
        let claims = issuer.verify(jwt, "access", now_unix)?;
        if let Some(&min_iat) = self.tokens_valid_after.get(&claims.sub)
            && claims.iat < min_iat
        {
            return Err(AccessFailure::TokenExpired);
        }
        Ok(claims)
    }

    /// Verifies a short-lived query ticket (`purpose = "ticket"`).
    ///
    /// Tickets above [`MAX_TICKET_LIFETIME_SECS`] are rejected even when
    /// correctly signed; bulk revocation applies as for access tokens.
    fn verify_ticket(&self, issuer: &TokenIssuer, ticket: &str, now_unix: u64) -> Option<TokenClaims> {
        let claims = issuer.verify(ticket, "ticket", now_unix).ok()?;
        if claims.exp.saturating_sub(claims.iat) > MAX_TICKET_LIFETIME_SECS {
            return None;
        }
        if let Some(&min_iat) = self.tokens_valid_after.get(&claims.sub)
            && claims.iat < min_iat
        {
            return None;
        }
        Some(claims)
    }

    /// Opens the session cookie: raw JWT without envelope config, else the
    /// first verifiable pair (`name=value` split on `;`, `except` names raw,
    /// others as `v1.` AEAD envelopes bound to the cookie name).
    fn open_cookie(&self, header: &str) -> Option<String> {
        let Some(ref aead) = self.cookie_aead else {
            return Some(String::from(header));
        };
        for pair in header.split(';') {
            let Some((name, value)) = pair.trim().split_once('=') else {
                continue;
            };
            if aead.except.iter().any(|allowed| allowed == name) {
                if !value.is_empty() {
                    return Some(String::from(value));
                }
            } else if let Some(sealed) = value.strip_prefix("v1.")
                && let Ok(envelope) = b64url_decode(sealed)
                && let Ok(plain) = orion_crypto::AeadCipher::new(aead.key_id, aead.key.clone())
                    .open(name.as_bytes(), &envelope)
                && let Ok(jwt) = String::from_utf8(plain)
                && !jwt.is_empty()
            {
                return Some(jwt);
            }
        }
        None
    }
}

pub use crate::basic::PasswordHasher;
