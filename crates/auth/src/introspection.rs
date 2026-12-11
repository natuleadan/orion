//! JWKS key resolution and caching `OAuth2` introspection (RFC 7662).
//!
//! [`JwksProvider`] resolves verification keys by `kid`; [`OAuthIntrospector`]
//! answers live-or-dead for opaque tokens. [`SingleFlightJwks`] coalesces key
//! resolutions and [`AsymmetricJwtVerifier`] verifies `RS256`/`EdDSA` tokens
//! without embedding public-key crypto in the core crate.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use orion_crypto::sha256;

use crate::error::AccessFailure;
use crate::jwt::{
    TokenClaims, b64url_decode, parse_and_validate_header, validate_claims_json,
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

/// JWA algorithms accepted by [`AsymmetricJwtVerifier`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AsymmetricAlg {
    /// RSASSA-PKCS1-v1_5 with SHA-256.
    Rs256,
    /// `EdDSA` over Ed25519.
    EdDsa,
}

impl AsymmetricAlg {
    /// Returns the JWA name of the algorithm.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rs256 => "RS256",
            Self::EdDsa => "EdDSA",
        }
    }
}

impl core::fmt::Display for AsymmetricAlg {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl core::str::FromStr for AsymmetricAlg {
    type Err = AccessFailure;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "RS256" => Ok(Self::Rs256),
            "EdDSA" => Ok(Self::EdDsa),
            _ => Err(AccessFailure::TokenAlgorithmRejected),
        }
    }
}

/// Caller-supplied public-key verifier for one JWA algorithm.
///
/// The core never links RSA or `EdDSA` itself; the consumer plugs the crypto
/// adapter and this crate only pins the algorithm, key bytes, and inputs.
pub trait JwksSignatureVerifier: Send + Sync {
    /// Verifies `signature` over `signing_input` with the resolved `key`.
    ///
    /// # Errors
    ///
    /// Returns [`AccessFailure::SignatureMismatch`] when verification fails.
    fn verify_jws(
        &self,
        alg: &str,
        key: &[u8],
        signing_input: &[u8],
        signature: &[u8],
    ) -> Result<(), AccessFailure>;
}

/// Memoizing wrapper that collapses duplicate key resolutions for one `kid`.
///
/// A `kid` already cached or being resolved never reaches the wrapped provider
/// again; this is the Sans-IO equivalent of a single-flight group. Resolution
/// counts are exposed so the coalescing is observable in tests.
#[derive(Clone)]
pub struct SingleFlightJwks<P> {
    inner: P,
    ttl_ms: u64,
    cached: BTreeMap<String, (Vec<u8>, u64)>,
    in_flight: BTreeSet<String>,
    resolutions: BTreeMap<String, u64>,
}

impl<P> core::fmt::Debug for SingleFlightJwks<P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SingleFlightJwks")
            .field("cached", &self.cached.len())
            .field("in_flight", &self.in_flight.len())
            .finish_non_exhaustive()
    }
}

impl<P: JwksProvider> SingleFlightJwks<P> {
    /// Wraps `inner` with a cache lifetime of `ttl_ms` (`0` disables caching).
    pub fn new(inner: P, ttl_ms: u64) -> Self {
        Self {
            inner,
            ttl_ms,
            cached: BTreeMap::new(),
            in_flight: BTreeSet::new(),
            resolutions: BTreeMap::new(),
        }
    }

    /// Resolves `kid`, issuing at most one provider call per cache generation.
    ///
    /// # Errors
    ///
    /// Returns [`AccessFailure::Unauthorized`] on reentrant resolution of the same
    /// `kid`, or the provider error when the underlying lookup fails.
    pub fn resolve(&mut self, kid: &str, now_ms: u64) -> Result<Vec<u8>, AccessFailure> {
        if let Some((key, expires_at)) = self.cached.get(kid)
            && now_ms < *expires_at
        {
            return Ok(key.clone());
        }
        if self.in_flight.contains(kid) {
            return Err(AccessFailure::Unauthorized);
        }
        self.in_flight.insert(String::from(kid));
        let result = self.inner.key_for(kid, now_ms);
        self.in_flight.remove(kid);
        *self.resolutions.entry(String::from(kid)).or_insert(0) += 1;
        if let Ok(key) = &result
            && self.ttl_ms > 0
        {
            self.cached.insert(String::from(kid), (key.clone(), now_ms.saturating_add(self.ttl_ms)));
        }
        result
    }
    /// Returns how many provider calls `kid` triggered.
    pub fn resolutions(&self, kid: &str) -> u64 {
        self.resolutions.get(kid).copied().unwrap_or(0)
    }
    /// Returns the number of cached keys.
    pub fn len(&self) -> usize {
        self.cached.len()
    }
    /// Returns `true` when no key is cached.
    pub fn is_empty(&self) -> bool {
        self.cached.is_empty()
    }
}
/// Strict `RS256`/`EdDSA` JWT verifier using JWKS key resolution by `kid`.
#[derive(Clone)]
pub struct AsymmetricJwtVerifier<P, V> {
    jwks: SingleFlightJwks<P>,
    verifier: V,
    expected_issuer: Option<String>,
    expected_audience: Option<String>,
}
impl<P, V> core::fmt::Debug for AsymmetricJwtVerifier<P, V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AsymmetricJwtVerifier")
            .field("jwks", &self.jwks)
            .field("expected_issuer", &self.expected_issuer)
            .field("expected_audience", &self.expected_audience)
            .finish_non_exhaustive()
    }
}
impl<P: JwksProvider, V: JwksSignatureVerifier> AsymmetricJwtVerifier<P, V> {
    /// Creates a verifier with a JWKS provider, crypto adapter, and cache TTL.
    pub fn new(jwks: P, verifier: V, ttl_ms: u64) -> Self {
        Self {
            jwks: SingleFlightJwks::new(jwks, ttl_ms),
            verifier,
            expected_issuer: None,
            expected_audience: None,
        }
    }
    /// Requires `iss` to equal `issuer` during verification.
    #[must_use]
    pub fn with_expected_issuer(mut self, issuer: impl Into<String>) -> Self {
        self.expected_issuer = Some(issuer.into());
        self
    }
    /// Requires `aud` to equal `audience` during verification.
    #[must_use]
    pub fn with_expected_audience(mut self, audience: impl Into<String>) -> Self {
        self.expected_audience = Some(audience.into());
        self
    }
    /// Returns how many JWKS lookups `kid` triggered.
    pub fn resolutions(&self, kid: &str) -> u64 {
        self.jwks.resolutions(kid)
    }
    /// Verifies an `RS256`/`EdDSA` JWT and returns its validated claims.
    ///
    /// # Errors
    ///
    /// Returns [`AccessFailure`] on header, algorithm, key, signature, purpose,
    /// issuer, audience, or expiration failure.
    pub fn verify(
        &mut self,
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
        let (alg, kid) = parse_and_validate_header(
            hdr_b64,
            &[AsymmetricAlg::Rs256.as_str(), AsymmetricAlg::EdDsa.as_str()],
        )?;
        let key = self.jwks.resolve(&kid, now_secs.saturating_mul(1_000))?;
        let sig_bytes = b64url_decode(sig_b64)?;
        let signing_input = alloc::format!("{hdr_b64}.{pay_b64}");
        self.verifier
            .verify_jws(&alg, &key, signing_input.as_bytes(), &sig_bytes)?;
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

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use orion_crypto::{ct_eq, sha256};

    use super::*;
    use crate::jwt::b64url_encode;

    #[derive(Debug)]
    struct CountingJwks {
        key: Vec<u8>,
        calls: AtomicUsize,
    }

    impl JwksProvider for CountingJwks {
        fn key_for(&self, _kid: &str, _now_ms: u64) -> Result<Vec<u8>, AccessFailure> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.key.clone())
        }
    }

    #[derive(Debug)]
    struct Sha256JwsVerifier;

    impl JwksSignatureVerifier for Sha256JwsVerifier {
        fn verify_jws(
            &self,
            alg: &str,
            key: &[u8],
            signing_input: &[u8],
            signature: &[u8],
        ) -> Result<(), AccessFailure> {
            let mut data = Vec::new();
            data.extend_from_slice(alg.as_bytes());
            data.push(b'.');
            data.extend_from_slice(key);
            data.push(b'.');
            data.extend_from_slice(signing_input);
            let expected = sha256(&data);
            if signature.len() == expected.len() && ct_eq(signature, &expected) {
                Ok(())
            } else {
                Err(AccessFailure::SignatureMismatch)
            }
        }
    }

    fn jws(alg: &str, kid: &str, key: &[u8], purpose: &str, exp: u64, extra: &str) -> String {
        let header = alloc::format!("{{\"alg\":\"{alg}\",\"typ\":\"JWT\",\"kid\":\"{kid}\"{extra}}}");
        let payload = alloc::format!(
            "{{\"sub\":\"user-1\",\"purpose\":\"{purpose}\",\"iat\":1,\"exp\":{exp},\"auth_time\":1}}"
        );
        let h = b64url_encode(header.as_bytes());
        let p = b64url_encode(payload.as_bytes());
        let signing = alloc::format!("{h}.{p}");
        let mut data = Vec::new();
        data.extend_from_slice(alg.as_bytes());
        data.push(b'.');
        data.extend_from_slice(key);
        data.push(b'.');
        data.extend_from_slice(signing.as_bytes());
        let sig = sha256(&data);
        alloc::format!("{signing}.{}", b64url_encode(sig.as_slice()))
    }

    fn verifier(ttl_ms: u64) -> AsymmetricJwtVerifier<CountingJwks, Sha256JwsVerifier> {
        let jwks = CountingJwks {
            key: b"public-key".to_vec(),
            calls: AtomicUsize::new(0),
        };
        AsymmetricJwtVerifier::new(jwks, Sha256JwsVerifier, ttl_ms)
    }

    #[test]
    fn verifies_rs256_and_eddsa_tokens() {
        let key = b"public-key";
        for alg in ["RS256", "EdDSA"] {
            let mut v = verifier(60_000);
            let token = jws(alg, "kid-1", key, "access", 2_000, "");
            let claims = v.verify(&token, "access", 1_000).expect("valid asymmetric token");
            assert_eq!(claims.sub, "user-1", "subject survives verification");
            assert_eq!(v.resolutions("kid-1"), 1, "one lookup per kid");
        }
    }

    #[test]
    fn single_flight_coalesces_key_resolutions() {
        let key = b"public-key";
        let mut v = verifier(60_000);
        let first = jws("RS256", "kid-1", key, "access", 2_000, "");
        let second = jws("EdDSA", "kid-1", key, "access", 2_000, "");
        assert!(v.verify(&first, "access", 1_000).is_ok());
        assert!(v.verify(&second, "access", 1_000).is_ok());
        assert_eq!(v.resolutions("kid-1"), 1, "duplicate kid shares one resolution");
        assert!(v.verify(&first, "access", 1_061).is_ok(), "cache expires and refreshes");
        assert_eq!(v.resolutions("kid-1"), 2, "expired key triggers one refresh");
    }

    #[test]
    fn rejects_confusion_and_hostile_headers() {
        let key = b"public-key";
        let mut v = verifier(60_000);
        let hs = jws("HS256", "kid-1", key, "access", 2_000, "");
        assert_eq!(v.verify(&hs, "access", 1_000), Err(AccessFailure::TokenAlgorithmRejected));
        let jku = jws("RS256", "kid-1", key, "access", 2_000, ",\"jku\":\"https://evil\"");
        assert_eq!(v.verify(&jku, "access", 1_000), Err(AccessFailure::TokenAlgorithmRejected));
        let bad_kid = jws("RS256", "kid/../x", key, "access", 2_000, "");
        assert_eq!(v.verify(&bad_kid, "access", 1_000), Err(AccessFailure::SignatureMismatch));
        let wrong_key = jws("RS256", "kid-1", b"other-key", "access", 2_000, "");
        assert_eq!(v.verify(&wrong_key, "access", 1_000), Err(AccessFailure::SignatureMismatch));
    }

    #[test]
    fn rejects_expired_and_wrong_purpose_claims() {
        let key = b"public-key";
        let mut v = verifier(60_000);
        let expired = jws("RS256", "kid-1", key, "access", 500, "");
        assert_eq!(v.verify(&expired, "access", 1_000), Err(AccessFailure::TokenExpired));
        let refresh = jws("RS256", "kid-1", key, "refresh", 2_000, "");
        assert_eq!(v.verify(&refresh, "access", 1_000), Err(AccessFailure::Forbidden));
    }
}
