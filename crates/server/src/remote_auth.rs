//! Remote JWKS and OAuth introspection clients over the guarded HTTP client.
//!
//! [`RemoteJwksProvider`] fetches a JWKS document through the
//! SSRF-guarded blocking client, caches keys per `kid` for a TTL, and
//! refreshes once on a cache miss - so a rotated `kid` resolves
//! without restarting. The fetch is blocking and bounded by
//! `fetch_timeout_ms`: callers on async workers must offload key
//! resolution to a blocking thread so a slow JWKS endpoint cannot
//! stall executor threads. The [`JwksProvider`] trait itself stays
//! sans-io and runtime-agnostic. Endpoints are plain `http://` (or sit behind
//! a TLS-terminating proxy of your own); an `https://` JWKS or
//! introspection URL fails closed as `Unauthorized` unless the client
//! carries a CA bundle (`ClientTlsConfig::ca_pem`) and the `tls` and
//! `rest` features are enabled, in which case the exchange is verified
//! TLS against that bundle. Duplicate `kid` entries in one document
//! resolve first-wins; empty `kid`s and empty key material are
//! skipped. Only public-key types are accepted: `RSA` (PKCS#1 DER from
//! `n` and `e`; a bare modulus when `e` is absent), `EC` `P-256` (SEC1
//! uncompressed point from `x` and `y`) and `OKP` `Ed25519` (raw 32-byte
//! `x`). Symmetric `oct` entries are rejected so a remote JWKS document
//! can never embed a shared secret.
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

use orion_client::client::{ClientTarget, OutboundHttpClient};
use orion_client::request_descriptor::percent_encode;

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
    ttl_ms: u64, max_document_bytes: u64, fetch_timeout_ms: u64,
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
            ttl_ms, max_document_bytes: MAX_DOCUMENT_BYTES, fetch_timeout_ms: FETCH_TIMEOUT_MS,
            cache: Mutex::new(BTreeMap::new()),
            refresh_lock: Mutex::new(()),
        }
    }

    /// Sets the fetch document ceiling and timeout (`1 MiB` / `10 s` by default).
    #[must_use]
    pub fn with_fetch_limits(mut self, max_document_bytes: u64, fetch_timeout_ms: u64) -> Self {
        self.max_document_bytes = max_document_bytes;
        self.fetch_timeout_ms = fetch_timeout_ms;
        self
    }

    fn fresh_key(&self, kid: &str, now_ms: u64) -> Option<Vec<u8>> {
        let cache = lock_cache(&self.cache);
        cache.get(kid).filter(|(_, expires)| now_ms < *expires).map(|(key, _)| key.clone())
    }

    fn refresh(&self, now_ms: u64, requested_kid: &str) -> Result<Vec<u8>, AccessFailure> {
        let target = ClientTarget::Url(self.jwks_url.clone());
        let bytes = self
            .client
            .fetch(&target, self.max_document_bytes, self.fetch_timeout_ms)
            .map_err(|_err| AccessFailure::Unauthorized)?;
        let parsed = parse_jwks_keys(&bytes).ok_or(AccessFailure::Unauthorized)?;
        let mut cache = lock_cache(&self.cache);
        cache.clear();
        let mut resolved = None;
        let expires_at = now_ms.saturating_add(self.ttl_ms);
        for (kid, key) in parsed {
            if resolved.is_none() && kid == requested_kid {
                resolved = Some(key.clone());
            }
            if self.ttl_ms > 0 {
                cache.entry(kid).or_insert((key, expires_at));
            }
        }
        resolved.ok_or(AccessFailure::Unauthorized)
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
        if self.ttl_ms > 0
            && let Some(key) = self.fresh_key(kid, now_ms)
        {
            return Ok(key);
        }
        // Serialize refreshes: concurrent misses coalesce onto one
        // fetch (the second caller re-checks the cache after waiting).
        let _refresh_guard = match self.refresh_lock.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if self.ttl_ms > 0
            && let Some(key) = self.fresh_key(kid, now_ms)
        {
            return Ok(key);
        }
        self.refresh(now_ms, kid)
    }
}

fn jwks_string<'a>(entry: &'a BTreeMap<String, JsonValue>, key: &str) -> Option<&'a str> {
    match entry.get(key) {
        Some(JsonValue::String(text)) => Some(text.as_str()),
        _ => None,
    }
}

fn jwk_bytes(entry: &BTreeMap<String, JsonValue>, key: &str) -> Option<Vec<u8>> {
    orion_crypto::decode_base64url(jwks_string(entry, key)?).ok()
}

fn der_unsigned_integer(value: &[u8], out: &mut Vec<u8>) -> Option<()> {
    let start = value.iter().position(|byte| *byte != 0)?;
    let trimmed = &value[start..];
    let pad = usize::from(trimmed[0] & 0x80 != 0);
    out.push(0x02);
    der_length(trimmed.len() + pad, out);
    if pad == 1 {
        out.push(0);
    }
    out.extend_from_slice(trimmed);
    Some(())
}

fn der_length(len: usize, out: &mut Vec<u8>) {
    if let Ok(short) = u8::try_from(len) && short < 0x80 {
        out.push(short);
        return;
    }
    let bytes = len.to_be_bytes();
    let significant: Vec<u8> = bytes.iter().copied().skip_while(|byte| *byte == 0).collect();
    out.push(0x80 | u8::try_from(significant.len()).unwrap_or(8));
    out.extend_from_slice(&significant);
}

/// Encodes an RSA public key as PKCS#1 `RSAPublicKey` DER from JWK `n` and `e`.
fn rsa_public_key_der(modulus: &[u8], exponent: &[u8]) -> Option<Vec<u8>> {
    let mut body = Vec::with_capacity(modulus.len() + exponent.len() + 12);
    der_unsigned_integer(modulus, &mut body)?;
    der_unsigned_integer(exponent, &mut body)?;
    let mut out = Vec::with_capacity(body.len() + 6);
    out.push(0x30);
    der_length(body.len(), &mut out);
    out.extend_from_slice(&body);
    Some(out)
}

/// Resolves the verification key bytes of one JWK entry.
///
/// `RSA` yields the PKCS#1 DER (or the bare modulus when no exponent is
/// published), `EC` (`P-256`) the SEC1 uncompressed point and `OKP`
/// (`Ed25519`) the raw 32-byte key. Symmetric `oct` and anything else are
/// skipped.
fn jwk_material(entry: &BTreeMap<String, JsonValue>) -> Option<Vec<u8>> {
    match jwks_string(entry, "kty")? {
        "RSA" => {
            let modulus = jwk_bytes(entry, "n")?;
            if entry.contains_key("e") {
                rsa_public_key_der(&modulus, &jwk_bytes(entry, "e")?)
            } else {
                Some(modulus)
            }
        }
        "EC" if jwks_string(entry, "crv") == Some("P-256") => {
            let (x, y) = (jwk_bytes(entry, "x")?, jwk_bytes(entry, "y")?);
            if x.len() != 32 || y.len() != 32 {
                return None;
            }
            let mut point = vec![0x04];
            point.extend_from_slice(&x);
            point.extend_from_slice(&y);
            Some(point)
        }
        "OKP" if jwks_string(entry, "crv") == Some("Ed25519") => {
            jwk_bytes(entry, "x").filter(|key| key.len() == 32)
        }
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
        let Some(decoded) = jwk_material(entry_map) else {
            continue;
        };
        if kid.is_empty() || decoded.is_empty() {
            continue;
        }
        out.push((kid.to_string(), decoded));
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
    authorization: Option<String>, max_document_bytes: u64, fetch_timeout_ms: u64,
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
    /// Sets the fetch document ceiling and timeout (`1 MiB` / `10 s` by default).
    #[must_use]
    pub fn with_fetch_limits(mut self, max_document_bytes: u64, fetch_timeout_ms: u64) -> Self {
        self.max_document_bytes = max_document_bytes;
        self.fetch_timeout_ms = fetch_timeout_ms;
        self
    }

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
        Self { client, endpoint_url: endpoint_url.into(), authorization, max_document_bytes: MAX_DOCUMENT_BYTES, fetch_timeout_ms: FETCH_TIMEOUT_MS }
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
                self.max_document_bytes,
                self.fetch_timeout_ms,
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
        let expires_at_ms = map.get("exp").and_then(JsonValue::as_u64).map_or(now_ms, |s| s.saturating_mul(1000));
        Ok(Introspection { active, sub, expires_at_ms })
    }
}
