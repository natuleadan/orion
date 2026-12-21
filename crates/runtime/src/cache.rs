//! Bounded `InMemoryCacheStore` and `TieredCache` implementing all 6 cache defenses.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use orion_contracts::{BoxFuture, CacheStore, Clock, DomainError};

pub use crate::bloom::BloomFilter;

#[derive(Debug, Clone)]
struct CacheEntry {
    value: Vec<u8>,
    expires_at_ms: u64,
    last_access: u64,
}

/// Bounded in-memory [`CacheStore`] driven by an injectable [`Clock`], evicting least-recently-used entries.
#[derive(Clone)]
pub struct InMemoryCacheStore {
    entries: Arc<Mutex<BTreeMap<String, CacheEntry>>>,
    clock: Arc<dyn Clock + Send + Sync>,
    max_entries: usize,
    seq: Arc<AtomicU64>,
}

impl std::fmt::Debug for InMemoryCacheStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InMemoryCacheStore")
            .field("max_entries", &self.max_entries)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct SystemWallClock;

impl Clock for SystemWallClock {
    fn now(&self) -> orion_contracts::Timestamp {
        let millis = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
        orion_contracts::Timestamp::from_unix_millis(millis)
    }
}

impl Default for InMemoryCacheStore {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryCacheStore {
 /// Creates an [`InMemoryCacheStore`] backed by the system wall clock and a 10,000-entry cap.
    pub fn new() -> Self {
        Self::with_clock(Arc::new(SystemWallClock), 10_000)
    }

 /// Creates a deterministic [`InMemoryCacheStore`] with an explicit [`Clock`] and capacity.
    pub fn with_clock(clock: Arc<dyn Clock + Send + Sync>, max_entries: usize) -> Self {
        Self {
            entries: Arc::new(Mutex::new(BTreeMap::new())),
            clock,
            max_entries: max_entries.max(1),
            seq: Arc::new(AtomicU64::new(0)),
        }
    }

    fn now_ms(&self) -> u64 {
        let ms = self.clock.now().to_unix_millis().unwrap_or(0);
        u64::try_from(ms.max(0)).unwrap_or(0)
    }

 /// Synchronous read helper.
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] if the internal lock is poisoned.
    pub fn get_sync(&self, key: &str) -> Result<Option<Vec<u8>>, DomainError> {
        let now = self.now_ms();
        let mut guard = self
            .entries
            .lock()
            .map_err(|_e| DomainError::new(orion_contracts::ErrorKind::Internal, "CACHE_LOCK", "lock poisoned"))?;
        let hit = match guard.get_mut(key) {
            Some(entry) if now < entry.expires_at_ms => {
                entry.last_access = self.seq.fetch_add(1, Ordering::Relaxed).saturating_add(1);
                Some(entry.value.clone())
            }
            _ => None,
        };
        if hit.is_none() {
            guard.remove(key);
        }
        Ok(hit)
    }

 /// Synchronous write helper.
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] if the internal lock is poisoned.
    pub fn set_sync(&self, key: &str, value: &[u8], ttl_ms: u64) -> Result<(), DomainError> {
        let now = self.now_ms();
        let mut guard = self
            .entries
            .lock()
            .map_err(|_e| DomainError::new(orion_contracts::ErrorKind::Internal, "CACHE_LOCK", "lock poisoned"))?;
        if !guard.contains_key(key) && guard.len() >= self.max_entries {
            guard.retain(|_, entry| now < entry.expires_at_ms);
            if guard.len() >= self.max_entries
                && let Some(victim) = guard
                    .iter()
                    .min_by_key(|(_, entry)| entry.last_access)
                    .map(|(victim, _)| victim.clone())
            {
                guard.remove(&victim);
            }
        }
        guard.insert(
            String::from(key),
            CacheEntry {
                value: value.to_vec(),
                expires_at_ms: now.saturating_add(ttl_ms),
                last_access: self.seq.fetch_add(1, Ordering::Relaxed).saturating_add(1),
            },
        );
        Ok(())
    }

 /// Synchronous single-key removal helper.
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] if the internal lock is poisoned.
    pub(crate) fn remove_key_sync(&self, key: &str) -> Result<bool, DomainError> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_e| DomainError::new(orion_contracts::ErrorKind::Internal, "CACHE_LOCK", "lock poisoned"))?;
        Ok(guard.remove(key).is_some())
    }

 /// Synchronous prefix invalidation helper.
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] if the internal lock is poisoned.
    pub fn remove_by_prefix_sync(&self, prefix: &str) -> Result<u64, DomainError> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_e| DomainError::new(orion_contracts::ErrorKind::Internal, "CACHE_LOCK", "lock poisoned"))?;
        let keys: Vec<String> = guard
            .keys()
            .filter(|k| k.starts_with(prefix))
            .cloned()
            .collect();
        let count = u64::try_from(keys.len()).unwrap_or(u64::MAX);
        for key in keys {
            guard.remove(&key);
        }
        Ok(count)
    }
}

impl CacheStore for InMemoryCacheStore {
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, DomainError>> {
        Box::pin(async move { self.get_sync(key) })
    }

    fn set<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
        ttl_ms: u64,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move { self.set_sync(key, value, ttl_ms) })
    }

    fn remove_by_prefix<'a>(
        &'a self,
        prefix: &'a str,
    ) -> BoxFuture<'a, Result<u64, DomainError>> {
        Box::pin(async move { self.remove_by_prefix_sync(prefix) })
    }
}

/// Composite HTTP cache key `(tenant, format, projection_role, query)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpCacheKey;

impl HttpCacheKey {
 /// Formats a tenant-isolated, role-isolated cache key.
    pub fn composite(tenant: &str, format: &str, role: &str, query: &str) -> String {
        format!("{tenant}|{format}|{role}|{query}")
    }
}

/// Metadata evaluated to decide whether an HTTP response may be stored in cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpCacheMetadata<'a> {
 /// Whether the request carried an `Authorization` header.
    pub has_authorization: bool,
 /// Whether the response carried a `Set-Cookie` header.
    pub has_set_cookie: bool,
 /// Raw `Cache-Control` header value.
    pub cache_control: &'a str,
 /// HTTP status code.
    pub status: u16,
}

/// Parsed `Cache-Control` directives relevant to storage decisions.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CacheControlDirectives {
    /// `no-store` directive present.
    pub no_store: bool,
    /// `no-cache` directive present.
    pub no_cache: bool,
    /// `private` directive present.
    pub private: bool,
    /// `max-age` delta-seconds, when syntactically valid.
    pub max_age_secs: Option<u64>,
    /// `s-maxage` delta-seconds, when syntactically valid.
    pub s_maxage_secs: Option<u64>,
}

/// Parses `Cache-Control` tokens, honoring quoted strings, into the
/// directives a shared cache must act on. Unknown or malformed
/// directives are ignored rather than guessed at.
#[must_use]
pub fn parse_cache_control(value: &str) -> CacheControlDirectives {
    let mut out = CacheControlDirectives::default();
    for token in split_cache_control_tokens(value) {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        let (name, raw_value) = match token.split_once('=') {
            Some((name, value)) => (name.trim(), Some(value.trim())),
            None => (token, None),
        };
        let parsed = raw_value.and_then(parse_delta_seconds);
        if name.eq_ignore_ascii_case("no-store") {
            out.no_store = true;
        } else if name.eq_ignore_ascii_case("no-cache") {
            out.no_cache = true;
        } else if name.eq_ignore_ascii_case("private") {
            out.private = true;
        } else if name.eq_ignore_ascii_case("max-age") {
            out.max_age_secs = parsed;
        } else if name.eq_ignore_ascii_case("s-maxage") {
            out.s_maxage_secs = parsed;
        }
    }
    out
}

fn split_cache_control_tokens(value: &str) -> Vec<&str> {
    let mut tokens = Vec::new();
    let mut start = 0_usize;
    let mut in_quotes = false;
    let mut escaped = false;
    for (index, byte) in value.bytes().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        match byte {
            b'\\' if in_quotes => escaped = true,
            b'"' => in_quotes = !in_quotes,
            b',' if !in_quotes => {
                tokens.push(&value[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    tokens.push(&value[start..]);
    tokens
}

fn parse_delta_seconds(raw: &str) -> Option<u64> {
    let raw = raw.strip_prefix('"').and_then(|rest| rest.strip_suffix('"')).unwrap_or(raw);
    if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u64>().ok()
}

/// Statuses a shared cache may store by default.
#[must_use]
pub const fn is_cacheable_status(status: u16) -> bool {
    matches!(status, 200..=299 | 300 | 301 | 304 | 308)
}

/// Whether a client `Cache-Control` forbids serving a stored response.
#[must_use]
pub fn cache_read_bypassed(request_cache_control: &str) -> bool {
    let directives = parse_cache_control(request_cache_control);
    directives.no_cache || directives.no_store || directives.max_age_secs == Some(0)
}

/// Effective entry lifetime: the configured TTL capped by the response
/// freshness lifetime (`s-maxage` wins for shared caches). `None` when
/// the response directives forbid storage.
#[must_use]
pub fn effective_cache_ttl_ms(configured_ms: u64, upstream_cache_directive: &str) -> Option<u64> {
    let directives = parse_cache_control(upstream_cache_directive);
    if directives.no_store || directives.no_cache || directives.private {
        return None;
    }
    let freshness_secs = directives.s_maxage_secs.or(directives.max_age_secs);
    Some(match freshness_secs {
        Some(secs) => configured_ms.min(secs.saturating_mul(1000)),
        None => configured_ms,
    })
}

/// Whether a `Vary` value names anything beyond the `Accept` header
/// already folded into the cache key, or `*`: such responses must not
/// be stored under a key that cannot reproduce the variation.
#[must_use]
pub fn vary_blocks_storage(vary: &str) -> bool {
    vary.split(',')
        .map(str::trim)
        .filter(|token| !token.is_empty())
        .any(|token| token == "*" || !token.eq_ignore_ascii_case("accept"))
}

/// Returns `false` when response/request carries `Authorization`,
/// `Set-Cookie`, a non-whitelisted status, or `no-store`/`no-cache`/
/// `private`/`max-age=0` directives.
pub fn is_http_response_cacheable(meta: HttpCacheMetadata<'_>) -> bool {
    if meta.has_authorization || meta.has_set_cookie || !is_cacheable_status(meta.status) {
        return false;
    }
    let directives = parse_cache_control(meta.cache_control);
    !directives.no_store
        && !directives.no_cache
        && !directives.private
        && directives.s_maxage_secs.or(directives.max_age_secs) != Some(0)
}

#[path = "cache_tiered.rs"]
mod tiered_impl;

pub use tiered_impl::{CacheRead, CacheSource, TieredCache, apply_ttl_jitter};

#[path = "cache_byte_kv.rs"]
mod byte_kv_impl;
pub use byte_kv_impl::{ByteKvCacheStore, InMemoryByteKvStore};
