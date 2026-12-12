//! JWKS key resolution and caching `OAuth2` introspection (RFC 7662).
//!
//! [`JwksProvider`] resolves verification keys by `kid`; [`OAuthIntrospector`]
//! answers live-or-dead for opaque tokens. [`SingleFlightJwks`] coalesces key
//! resolutions and [`AsymmetricJwtVerifier`] verifies `RS256`/`EdDSA` tokens
//! without embedding public-key crypto in the core crate.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use orion_crypto::sha256;

use crate::error::AccessFailure;

pub use crate::asymmetric_jwt::{
    AsymmetricAlg, AsymmetricJwtVerifier, JwksSignatureVerifier, SingleFlightJwks,
};

/// Resolves verification key bytes for a JOSE `kid`.
pub trait JwksProvider: Send + Sync {
    /// Returns the key for `kid`, or [`AccessFailure::Unauthorized`] when unknown.
    ///
    /// # Errors
    ///
    /// Returns [`AccessFailure::Unauthorized`] for unknown or expired keys.
    fn key_for(&self, kid: &str, now_ms: u64) -> Result<Vec<u8>, AccessFailure>;
}

/// Static in-memory [`JwksProvider`] for tests and pinned deployments.
#[derive(Debug, Default, Clone)]
pub struct StaticJwks {
    keys: BTreeMap<String, (Vec<u8>, u64)>,
}

impl StaticJwks {
    /// Creates an empty key set.
    pub fn new() -> Self { Self::default() }
    /// Pins `key` for `kid` until `expires_at_ms` (`u64::MAX` = no expiry).
    pub fn insert(&mut self, kid: impl Into<String>, key: Vec<u8>, expires_at_ms: u64) {
        self.keys.insert(kid.into(), (key, expires_at_ms));
    }
    /// Removes the key for `kid`, returning whether one existed.
    pub fn remove(&mut self, kid: &str) -> bool {
        self.keys.remove(kid).is_some()
    }
}

impl JwksProvider for StaticJwks {
    fn key_for(&self, kid: &str, now_ms: u64) -> Result<Vec<u8>, AccessFailure> {
        match self.keys.get(kid) {
            Some((key, expires_at)) if now_ms < *expires_at => Ok(key.clone()),
            _ => Err(AccessFailure::Unauthorized),
        }
    }
}

/// Introspection answer for one opaque token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Introspection {
    /// Whether the token is currently live.
    pub active: bool,
    /// Subject the token was issued to.
    pub sub: String,
    /// Expiration timestamp in milliseconds.
    pub expires_at_ms: u64,
}

/// RFC 7662 token introspection port.
pub trait OAuthIntrospector: Send + Sync {
    /// Answers live-or-dead for `token`; transport failures are `Err`.
    ///
    /// # Errors
    ///
    /// Returns [`AccessFailure`] when the introspection call itself fails.
    fn introspect(&self, token: &str, now_ms: u64) -> Result<Introspection, AccessFailure>;
}

/// Caches only active answers keyed by token digest; inactives are never stored and revokes evict.
/// Raw bearer tokens are never retained; the inner introspector's Debug is the consumer's responsibility.
#[derive(Default, Clone)]
pub struct CachingIntrospector<I> {
    inner: I,
    cached: BTreeMap<[u8; 32], (String, u64)>,
    max_entries: usize,
}

impl<I: core::fmt::Debug> core::fmt::Debug for CachingIntrospector<I> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CachingIntrospector")
            .field("inner", &self.inner)
            .field("cached_entries", &self.cached.len())
            .field("max_entries", &self.max_entries)
            .finish()
    }
}

impl<I> CachingIntrospector<I> {
    /// Caches up to `max_entries` live answers (`0` = unbounded).
    pub fn new(inner: I, max_entries: usize) -> Self {
        Self {
            inner,
            cached: BTreeMap::new(),
            max_entries,
        }
    }
    /// Evicts any cached answer for `token` (call on revocation).
    pub fn revoke(&mut self, token: &str) {
        self.cached.remove(&sha256(token.as_bytes()));
    }
    /// Returns the live cache size (for tests and monitoring).
    pub fn len(&self) -> usize {
        self.cached.len()
    }
    /// Returns `true` when nothing is cached.
    pub fn is_empty(&self) -> bool {
        self.cached.is_empty()
    }
    fn evict_nearest_expiry(&mut self) {
        let oldest = self.cached.iter().min_by_key(|(_, (_, exp))| *exp).map(|(d, _)| *d);
        if let Some(digest) = oldest {
            self.cached.remove(&digest);
        }
    }
}

impl<I: OAuthIntrospector> CachingIntrospector<I> {
    /// Answers from cache when live, else delegates and caches actives only.
    ///
    /// # Errors
    ///
    /// Propagates the inner [`AccessFailure`] when delegation fails.
    pub fn introspect(&mut self, token: &str, now_ms: u64) -> Result<Introspection, AccessFailure> {
        if let Some((sub, exp)) = self.cached.get(&sha256(token.as_bytes()))
            && now_ms < *exp
        {
            return Ok(Introspection {
                active: true,
                sub: sub.clone(),
                expires_at_ms: *exp,
            });
        }
        let answer = self.inner.introspect(token, now_ms)?;
        if answer.active && now_ms < answer.expires_at_ms {
            if self.max_entries > 0 {
                while self.cached.len() >= self.max_entries {
                    let before = self.cached.len();
                    self.evict_nearest_expiry();
                    if self.cached.len() == before {
                        break;
                    }
                }
            }
            self.cached.insert(
                sha256(token.as_bytes()),
                (answer.sub.clone(), answer.expires_at_ms),
            );
        }
        Ok(answer)
    }
}
