//! Storage port and reference password hashing for the opt-in identity service.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use orion_auth::PasswordHasher;
use orion_contracts::{DomainError, ErrorKind};
use orion_crypto::{ct_eq, decode_base64url, encode_base64url, hmac_sha256};

/// Controls whether public registration accepts client-supplied role and tenant claims.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum RegistrationClaimsPolicy {
    /// Ignores client-supplied `roles` and `tenant_id`, applying server defaults (default).
    #[default]
    ServerDefaults,
    /// Accepts validated `roles` and `tenant_id` from self-registration payloads.
    AllowClientClaims,
}

/// Configuration for [`crate::identity_routes::IdentityService`] routes, lifetimes and lockout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityConfig {
    /// Route prefix mounted by the adapter (default `"/auth"`).
    pub route_prefix: String,
    /// Access JWT lifetime in seconds (default `900`).
    pub access_ttl_secs: u64,
    /// Refresh session lifetime in seconds (default `86_400`).
    pub refresh_ttl_secs: u64,
    /// Consecutive failed logins before lockout (default `5`).
    pub max_login_attempts: u32,
    /// Lockout failure window in milliseconds (default `300_000`).
    pub lockout_window_ms: u64,
    /// Lockout duration in milliseconds (default `900_000`).
    pub lockout_duration_ms: u64,
    /// Policy governing `roles` and `tenant_id` during self-registration.
    pub registration_claims: RegistrationClaimsPolicy,
    /// Default roles granted under [`RegistrationClaimsPolicy::ServerDefaults`].
    pub default_roles: Vec<String>,
    /// Maximum concurrent identity sessions (`0` restores the 4 096 default).
    pub max_sessions: usize,
    /// Maximum concurrent sessions per subject (`0` restores the 64 default).
    pub max_sessions_per_subject: usize,
}

impl Default for IdentityConfig {
    fn default() -> Self {
        Self {
            route_prefix: String::from("/auth"),
            access_ttl_secs: 900,
            refresh_ttl_secs: 86_400,
            max_login_attempts: 5,
            lockout_window_ms: 300_000,
            lockout_duration_ms: 900_000,
            registration_claims: RegistrationClaimsPolicy::ServerDefaults,
            default_roles: Vec::new(),
            max_sessions: 4_096,
            max_sessions_per_subject: 64,
        }
    }
}

impl IdentityConfig {
    /// Changes the mount prefix (normalized with a leading `/` and no trailing `/`).
    #[must_use]
    pub fn with_route_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.route_prefix = normalize_prefix(&prefix.into());
        self
    }

    /// Sets the issued access JWT lifetime in seconds.
    #[must_use]
    pub const fn with_access_ttl_secs(mut self, access_ttl_secs: u64) -> Self {
        self.access_ttl_secs = access_ttl_secs;
        self
    }

    /// Overrides the login brute-force lockout budgets.
    #[must_use]
    pub const fn with_lockout(
        mut self,
        max_attempts: u32,
        window_ms: u64,
        duration_ms: u64,
    ) -> Self {
        self.max_login_attempts = max_attempts;
        self.lockout_window_ms = window_ms;
        self.lockout_duration_ms = duration_ms;
        self
    }

    /// Selects how `roles` and `tenant_id` are assigned during registration.
    #[must_use]
    pub const fn with_registration_claims(mut self, policy: RegistrationClaimsPolicy) -> Self {
        self.registration_claims = policy;
        self
    }

    /// Sets the server-assigned roles granted to newly registered accounts.
    #[must_use]
    pub fn with_default_roles(mut self, roles: Vec<String>) -> Self {
        self.default_roles = roles;
        self
    }

    /// Overrides the identity session caps (`0` restores the defaults).
    #[must_use]
    pub const fn with_session_caps(
        mut self,
        max_sessions: usize,
        max_sessions_per_subject: usize,
    ) -> Self {
        self.max_sessions = max_sessions;
        self.max_sessions_per_subject = max_sessions_per_subject;
        self
    }
}

pub(crate) fn normalize_prefix(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        String::from("/auth")
    } else if trimmed.starts_with('/') {
        String::from(trimmed)
    } else {
        format!("/{trimmed}")
    }
}

/// Registered user record managed by [`IdentityStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityUser {
    /// Stable subject identifier (`sub` claim in issued tokens).
    pub subject_id: String,
    /// Unique login username.
    pub username: String,
    /// Stored password hash (never serialized in API responses).
    pub password_hash: String,
    /// Roles granted to tokens issued for this user.
    pub roles: Vec<String>,
    /// Optional tenant binding attached to issued tokens.
    pub tenant_id: Option<String>,
}

/// Engine-agnostic persistence port for [`crate::identity_routes::IdentityService`].
pub trait IdentityStore: Send + Sync {
    /// Persists a newly registered user.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Conflict`] (`IDENTITY_USERNAME_TAKEN`) when `username` already exists.
    fn create_user(&self, user: IdentityUser) -> Result<(), DomainError>;

    /// Looks up a user by login `username`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] on store failure.
    fn find_by_username(&self, username: &str) -> Result<Option<IdentityUser>, DomainError>;

    /// Looks up a user by `subject_id`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] on store failure.
    fn find_by_subject(&self, subject_id: &str) -> Result<Option<IdentityUser>, DomainError>;
}

/// Extends [`PasswordHasher`] with hash generation for user registration.
pub trait PasswordHashGenerator: PasswordHasher {
    /// Hashes a plain password into a self-contained encoded string.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when hashing fails.
    fn hash_password(&self, password: &str) -> Result<String, DomainError>;
}

#[derive(Debug, Default)]
struct MemoryUsers {
    by_subject: BTreeMap<String, IdentityUser>,
    subject_by_username: BTreeMap<String, String>,
}

/// Thread-safe in-memory [`IdentityStore`] reference adapter.
#[derive(Debug, Default)]
pub struct InMemoryIdentityStore {
    inner: Mutex<MemoryUsers>,
}

impl InMemoryIdentityStore {
    /// Creates an empty in-memory user store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl IdentityStore for InMemoryIdentityStore {
    fn create_user(&self, user: IdentityUser) -> Result<(), DomainError> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.subject_by_username.contains_key(&user.username)
            || guard.by_subject.contains_key(&user.subject_id)
        {
            return Err(DomainError::new(
                ErrorKind::Conflict,
                "IDENTITY_USERNAME_TAKEN",
                "username or subject already registered",
            ));
        }
        guard
            .subject_by_username
            .insert(user.username.clone(), user.subject_id.clone());
        guard.by_subject.insert(user.subject_id.clone(), user);
        Ok(())
    }

    fn find_by_username(&self, username: &str) -> Result<Option<IdentityUser>, DomainError> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(guard
            .subject_by_username
            .get(username)
            .and_then(|subject| guard.by_subject.get(subject))
            .cloned())
    }

    fn find_by_subject(&self, subject_id: &str) -> Result<Option<IdentityUser>, DomainError> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(guard.by_subject.get(subject_id).cloned())
    }
}

/// Zero-dependency HMAC-SHA256 salted [`PasswordHashGenerator`] reference adapter.
///
/// Consumers requiring memory-hard hashing can plug `orion_auth::Argon2idPasswordHasher`
/// wrapped in their own [`PasswordHashGenerator`] implementation without modifying callers.
pub struct KeyedPasswordHasher {
    pepper: Vec<u8>,
    nonce_seq: AtomicU64,
}

impl std::fmt::Debug for KeyedPasswordHasher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyedPasswordHasher")
            .field("pepper", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl KeyedPasswordHasher {
    /// Creates a salted HMAC-SHA256 password hasher keyed by `pepper`.
    #[must_use]
    pub fn new(pepper: impl Into<Vec<u8>>) -> Self {
        Self {
            pepper: pepper.into(),
            nonce_seq: AtomicU64::new(1),
        }
    }

    fn derive_tag(&self, salt: &[u8], password: &str) -> [u8; 32] {
        let mut msg = Vec::with_capacity(salt.len().saturating_add(password.len()).saturating_add(1));
        msg.extend_from_slice(salt);
        msg.push(0x00);
        msg.extend_from_slice(password.as_bytes());
        hmac_sha256(&self.pepper, &msg)
    }
}

impl PasswordHasher for KeyedPasswordHasher {
    fn verify(&self, password: &str, encoded_hash: &str) -> (bool, bool) {
        let Some(rest) = encoded_hash.strip_prefix("v1$") else {
            self.dummy_verify(password);
            return (false, false);
        };
        let Some((salt_b64, tag_b64)) = rest.split_once('$') else {
            self.dummy_verify(password);
            return (false, false);
        };
        let (Ok(salt), Ok(expected)) = (decode_base64url(salt_b64), decode_base64url(tag_b64)) else {
            self.dummy_verify(password);
            return (false, false);
        };
        if salt.is_empty() || expected.len() != 32 {
            self.dummy_verify(password);
            return (false, false);
        }
        let actual = self.derive_tag(&salt, password);
        (ct_eq(&actual, &expected), false)
    }

    fn dummy_verify(&self, password: &str) {
        let _ = self.derive_tag(b"orion-dummy-salt", password);
    }
}

impl PasswordHashGenerator for KeyedPasswordHasher {
    fn hash_password(&self, password: &str) -> Result<String, DomainError> {
        let seq = self.nonce_seq.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0_u128, |elapsed| elapsed.as_nanos());
        let mut seed = Vec::with_capacity(24);
        seed.extend_from_slice(&seq.to_le_bytes());
        seed.extend_from_slice(&nanos.to_le_bytes());
        let salt_digest = hmac_sha256(&self.pepper, &seed);
        let salt = &salt_digest[..16];
        let tag = self.derive_tag(salt, password);
        Ok(format!("v1${}${}", encode_base64url(salt), encode_base64url(&tag)))
    }
}
