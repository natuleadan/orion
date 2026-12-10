//! Remote JWKS and OAuth introspection clients over the guarded HTTP client.
//!
//! [`RemoteJwksProvider`] fetches a JWKS document through the
//! SSRF-guarded blocking client, caches keys per `kid` for a TTL, and
//! refreshes once on a cache miss — so a rotated `kid` resolves
//! without restarting. Endpoints must be plain `http://` (or sit
//! behind a TLS-terminating proxy of your own): the inherited
//! client rejects `https` by policy, so an `https://` JWKS or
//! introspection URL fails closed as `Unauthorized` rather than
//! attempting TLS here. Duplicate `kid` entries in one document
//! resolve first-wins; empty `kid`s and empty key material are
//! skipped. Supported key types: `oct` (decoded `k` bytes)
//! and `RSA` (decoded modulus `n` bytes; the consumer's
//! `JwksSignatureVerifier` combines it with its configured exponent).
//! [`RemoteOAuthIntrospector`] posts RFC 7662 form requests and
//! parses the JSON answer; wrap it in
//! [`CachingIntrospector`](orion_auth::CachingIntrospector) for
//! verdict caching. Transport failures surface as
//! [`AccessFailure::Unauthorized`] so remote detail never leaks through
//! the anti-oracle surface.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};

use orion_auth::{AccessFailure, Introspection, JwksProvider, OAuthIntrospector};
use orion_codec::{JsonValue, parse_json};

use crate::client::{ClientTarget, OutboundHttpClient};
use crate::request_descriptor::percent_encode;

const MAX_DOCUMENT_BYTES: u64 = 1_048_576;
const FETCH_TIMEOUT_MS: u64 = 10_000;

fn lock_cache(
    cache: &Mutex<BTreeMap<String, (Vec<u8>, u64)>>,
) -> MutexGuard<'_, BTreeMap<String, (Vec<u8>, u64)>> {
    match cache.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// [`JwksProvider`] resolving keys from a remote JWKS document.
pub struct RemoteJwksProvider {
    client: Arc<OutboundHttpClient>,
    jwks_url: String,
    ttl_ms: u64,
    cache: Mutex<BTreeMap<String, (Vec<u8>, u64)>>,
    refresh_lock: Mutex<()>,
}

impl std::fmt::Debug for RemoteJwksProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteJwksProvider")
            .field("jwks_url", &self.jwks_url)
            .field("ttl_ms", &self.ttl_ms)
            .field("cached_kids", &lock_cache(&self.cache).len())
            .finish_non_exhaustive()
    }
}

impl RemoteJwksProvider {
    /// Creates a provider fetching `jwks_url` through `client`.
    ///
    /// Cached keys expire `ttl_ms` after each successful fetch; an
    /// unknown or expired `kid` triggers exactly one refresh
    /// (concurrent misses coalesce onto that one fetch). A `ttl_ms`
    /// of `0` disables caching: every call fetches.
    #[must_use]
    pub fn new(client: Arc<OutboundHttpClient>, jwks_url: impl Into<String>, ttl_ms: u64) -> Self {
        Self {
            client,
            jwks_url: jwks_url.into(),
            ttl_ms,
            cache: Mutex::new(BTreeMap::new()),
            refresh_lock: Mutex::new(()),
        }
    }

    fn fresh_key(&self, kid: &str, now_ms: u64) -> Option<Vec<u8>> {
        let cache = lock_cache(&self.cache);
        cache.get(kid).filter(|(_, expires)| now_ms < *expires).map(|(key, _)| key.clone())
    }

    fn refresh(&self, now_ms: u64) -> Result<(), AccessFailure> {
        let target = ClientTarget::Url(self.jwks_url.clone());
        let bytes = self
            .client
            .fetch(&target, MAX_DOCUMENT_BYTES, FETCH_TIMEOUT_MS)
            .map_err(|_err| AccessFailure::Unauthorized)?;
        let parsed = parse_jwks_keys(&bytes).ok_or(AccessFailure::Unauthorized)?;
        let mut cache = lock_cache(&self.cache);
        cache.clear();
        let expires_at = now_ms.saturating_add(self.ttl_ms);
        for (kid, key) in parsed {
            cache.entry(kid).or_insert((key, expires_at));
        }
        Ok(())
    }
}

impl JwksProvider for RemoteJwksProvider {
    /// Returns the (possibly just-refreshed) key for `kid`.
    ///
    /// # Errors
    ///
    /// Returns [`AccessFailure::Unauthorized`] when the document cannot be
    /// fetched or parsed, or `kid` is absent after one refresh.
    fn key_for(&self, kid: &str, now_ms: u64) -> Result<Vec<u8>, AccessFailure> {
        if let Some(key) = self.fresh_key(kid, now_ms) {
            return Ok(key);
        }
        // Serialize refreshes: concurrent misses coalesce onto one
        // fetch (the second caller re-checks the cache after waiting).
        let _refresh_guard = match self.refresh_lock.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(key) = self.fresh_key(kid, now_ms) {
            return Ok(key);
        }
        self.refresh(now_ms)?;
        self.fresh_key(kid, now_ms).ok_or(AccessFailure::Unauthorized)
    }
}

fn jwks_string<'a>(entry: &'a BTreeMap<String, JsonValue>, key: &str) -> Option<&'a str> {
    match entry.get(key) {
        Some(JsonValue::String(text)) => Some(text.as_str()),
        _ => None,
    }
}

fn parse_jwks_keys(bytes: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
    let text = core::str::from_utf8(bytes).ok()?;
    let root = parse_json(text).ok()?;
    let JsonValue::Object(map) = &root else {
        return None;
    };
    let JsonValue::Array(entries) = map.get("keys")? else {
        return None;
    };
    let mut out = Vec::new();
    for entry in entries {
        let JsonValue::Object(entry_map) = entry else {
            continue;
        };
        let Some(kid) = jwks_string(entry_map, "kid") else {
            continue;
        };
        let material = match jwks_string(entry_map, "kty") {
            Some("oct") => jwks_string(entry_map, "k"),
            Some("RSA") => jwks_string(entry_map, "n"),
            _ => None,
        };
        let Some(material) = material else {
            continue;
        };
        if kid.is_empty() {
            continue;
        }
        if let Ok(decoded) = orion_crypto::decode_base64url(material) {
            if !decoded.is_empty() {
                out.push((kid.to_string(), decoded));
            }
        }
    }
    Some(out)
}

/// [`OAuthIntrospector`] posting RFC 7662 form requests remotely.
///
/// Answers are returned as the endpoint states them: an `active`
/// answer whose `exp` is already past still reports `active: true`
/// here (only the cache layer treats it as stale), and a missing
/// `exp` becomes the call's `now_ms`.
#[derive(Clone)]
pub struct RemoteOAuthIntrospector {
    client: Arc<OutboundHttpClient>,
    endpoint_url: String,
    authorization: Option<String>,
}

impl std::fmt::Debug for RemoteOAuthIntrospector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteOAuthIntrospector")
            .field("endpoint_url", &self.endpoint_url)
            .field("authorization", &self.authorization.is_some())
            .finish_non_exhaustive()
    }
}

impl RemoteOAuthIntrospector {
    /// Creates an introspector for `endpoint_url` through `client`.
    ///
    /// `authorization`, when set, is sent verbatim as the
    /// `Authorization` header value (the consumer builds it from its
    /// own client credentials).
    #[must_use]
    pub fn new(
        client: Arc<OutboundHttpClient>,
        endpoint_url: impl Into<String>,
        authorization: Option<String>,
    ) -> Self {
        Self { client, endpoint_url: endpoint_url.into(), authorization }
    }
}

impl OAuthIntrospector for RemoteOAuthIntrospector {
    /// Introspects one opaque token via a form POST.
    ///
    /// # Errors
    ///
    /// Returns [`AccessFailure::Unauthorized`] for malformed tokens,
    /// transport failures, and unparseable answers alike
    /// (anti-oracle: remote detail never leaks).
    fn introspect(&self, token: &str, now_ms: u64) -> Result<Introspection, AccessFailure> {
        if token.is_empty() || token.bytes().any(|byte| byte < 0x21 || byte == 0x7f) {
            return Err(AccessFailure::Unauthorized);
        }
        let body = format!("token={}", percent_encode(token));
        let mut headers: Vec<(String, String)> =
            vec![(String::from("content-type"), String::from("application/x-www-form-urlencoded"))];
        if let Some(authorization) = &self.authorization {
            headers.push((String::from("authorization"), authorization.clone()));
        }
        let target = ClientTarget::Url(self.endpoint_url.clone());
        let bytes = self
            .client
            .fetch_method(
                &target,
                "POST",
                body.as_bytes(),
                &headers,
                MAX_DOCUMENT_BYTES,
                FETCH_TIMEOUT_MS,
            )
            .map_err(|_err| AccessFailure::Unauthorized)?;
        let text = core::str::from_utf8(&bytes).map_err(|_err| AccessFailure::Unauthorized)?;
        let root = parse_json(text).map_err(|_err| AccessFailure::Unauthorized)?;
        let JsonValue::Object(map) = &root else {
            return Err(AccessFailure::Unauthorized);
        };
        let active = match map.get("active") {
            Some(JsonValue::Bool(flag)) => *flag,
            _ => return Err(AccessFailure::Unauthorized),
        };
        let sub = match map.get("sub") {
            Some(JsonValue::String(text)) => text.clone(),
            _ => String::new(),
        };
        let expires_at_ms = match map.get("exp") {
            Some(JsonValue::Integer(seconds)) => {
                u64::try_from(*seconds).map_or(now_ms, |s| s.saturating_mul(1000))
            }
            _ => now_ms,
        };
        Ok(Introspection { active, sub, expires_at_ms })
    }
}
