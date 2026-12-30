//! Bounded `InMemoryCacheStore` and `TieredCache` implementing all 6 cache defenses.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use orion_contracts::{BoxFuture, CacheStore, Clock, DomainError};

pub use crate::bloom::BloomFilter;

const CACHE_SHARDS: usize = 16;
const EVICT_SAMPLE_SIZE: usize = 16;

#[repr(align(128))]
#[derive(Debug)]
struct PaddedSeq(AtomicU64);

#[derive(Debug)]
struct CacheEntry {
    value: Vec<u8>,
    expires_at_ms: u64,
    last_access: AtomicU64,
}

#[derive(Debug, Default)]
struct CacheShard {
    entries: RwLock<BTreeMap<String, CacheEntry>>,
    evict_cursor: AtomicU64,
}

fn shard_hash(key: &str) -> usize {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for byte in key.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    usize::try_from(hash & 0xffff_ffff).unwrap_or(0)
}

/// Bounded in-memory [`CacheStore`] driven by an injectable [`Clock`], with
/// sharded read-write locks and O(1) bounded sampled-LRU eviction.
#[derive(Clone)]
pub struct InMemoryCacheStore {
    shards: Arc<[CacheShard]>,
    clock: Arc<dyn Clock + Send + Sync>,
    max_entries: usize,
    per_shard_cap: usize,
    seq: Arc<PaddedSeq>,
}

impl std::fmt::Debug for InMemoryCacheStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InMemoryCacheStore")
            .field("max_entries", &self.max_entries)
            .field("shards", &self.shards.len())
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
    ///
    /// Capacities below `64` use a single shard for exact bounds; larger
    /// capacities partition across 16 shards (`per_shard_cap = ceil(cap / 16)`,
    /// up to `cap + 15` entries total) with O(1) sampled approximate-LRU eviction.
    pub fn with_clock(clock: Arc<dyn Clock + Send + Sync>, max_entries: usize) -> Self {
        let cap = max_entries.max(1);
        let shard_count = if cap < 64 { 1 } else { CACHE_SHARDS };
        let per_shard_cap = cap.div_ceil(shard_count).max(1);
        let shards: Vec<CacheShard> = (0..shard_count).map(|_| CacheShard::default()).collect();
        Self {
            shards: Arc::from(shards),
            clock,
            max_entries: cap,
            per_shard_cap,
            seq: Arc::new(PaddedSeq(AtomicU64::new(0))),
        }
    }

    fn shard_for(&self, key: &str) -> &CacheShard {
        if self.shards.len() == 1 {
            &self.shards[0]
        } else {
            &self.shards[shard_hash(key) & (CACHE_SHARDS - 1)]
        }
    }

    fn now_ms(&self) -> u64 {
        let ms = self.clock.now().to_unix_millis().unwrap_or(0);
        u64::try_from(ms.max(0)).unwrap_or(0)
    }

    fn next_seq(&self) -> u64 {
        self.seq.0.fetch_add(1, Ordering::Relaxed).saturating_add(1)
    }

    /// Synchronous read helper taking a shared read lock on live hits.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if the internal lock is poisoned.
    pub fn get_sync(&self, key: &str) -> Result<Option<Vec<u8>>, DomainError> {
        let now = self.now_ms();
        let shard = self.shard_for(key);
        let expired = {
            let guard = shard.entries.read().map_err(|_e| {
                DomainError::new(orion_contracts::ErrorKind::Internal, "CACHE_LOCK", "lock poisoned")
            })?;
            match guard.get(key) {
                Some(entry) if now < entry.expires_at_ms => {
                    entry.last_access.store(self.next_seq(), Ordering::Relaxed);
                    return Ok(Some(entry.value.clone()));
                }
                Some(_) => true,
                None => false,
            }
        };
        if expired {
            let mut guard = shard.entries.write().map_err(|_e| {
                DomainError::new(orion_contracts::ErrorKind::Internal, "CACHE_LOCK", "lock poisoned")
            })?;
            if guard.get(key).is_some_and(|entry| now >= entry.expires_at_ms) {
                guard.remove(key);
            }
        }
        Ok(None)
    }

    /// Synchronous write helper with O(1) bounded sampled eviction at capacity.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if the internal lock is poisoned.
    pub fn set_sync(&self, key: &str, value: &[u8], ttl_ms: u64) -> Result<(), DomainError> {
        let now = self.now_ms();
        let shard = self.shard_for(key);
        let mut guard = shard.entries.write().map_err(|_e| {
            DomainError::new(orion_contracts::ErrorKind::Internal, "CACHE_LOCK", "lock poisoned")
        })?;
        if !guard.contains_key(key) && guard.len() >= self.per_shard_cap {
            let victim = select_eviction_victim(&guard, now, &shard.evict_cursor);
            if let Some(victim) = victim {
                guard.remove(&victim);
            }
        }
        guard.insert(
            String::from(key),
            CacheEntry {
                value: value.to_vec(),
                expires_at_ms: now.saturating_add(ttl_ms),
                last_access: AtomicU64::new(self.next_seq()),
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
        let shard = self.shard_for(key);
        let mut guard = shard.entries.write().map_err(|_e| {
            DomainError::new(orion_contracts::ErrorKind::Internal, "CACHE_LOCK", "lock poisoned")
        })?;
        Ok(guard.remove(key).is_some())
    }

    /// Synchronous prefix invalidation helper.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if the internal lock is poisoned.
    pub fn remove_by_prefix_sync(&self, prefix: &str) -> Result<u64, DomainError> {
        let mut removed = 0_u64;
        for shard in self.shards.iter() {
            let mut guard = shard.entries.write().map_err(|_e| {
                DomainError::new(orion_contracts::ErrorKind::Internal, "CACHE_LOCK", "lock poisoned")
            })?;
            let keys: Vec<String> = guard
                .keys()
                .filter(|k| k.starts_with(prefix))
                .cloned()
                .collect();
            removed = removed.saturating_add(u64::try_from(keys.len()).unwrap_or(u64::MAX));
            for key in keys {
                guard.remove(&key);
            }
        }
        Ok(removed)
    }
}

fn select_eviction_victim(
    entries: &BTreeMap<String, CacheEntry>,
    now_ms: u64,
    cursor: &AtomicU64,
) -> Option<String> {
    let len = entries.len();
    if len == 0 {
        return None;
    }
    let step = (len / EVICT_SAMPLE_SIZE).max(1);
    let offset = usize::try_from(cursor.fetch_add(1, Ordering::Relaxed)).unwrap_or(0) % step;
    let mut best_lru: Option<(&str, u64)> = None;
    for (key, entry) in entries.iter().skip(offset).step_by(step).take(EVICT_SAMPLE_SIZE) {
        if now_ms >= entry.expires_at_ms {
            return Some(key.clone());
        }
        let access = entry.last_access.load(Ordering::Relaxed);
        if best_lru.is_none_or(|(_, prev)| access < prev) {
            best_lru = Some((key.as_str(), access));
        }
    }
    best_lru.map(|(k, _)| String::from(k))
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
#[non_exhaustive]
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
    /// `stale-while-revalidate` delta-seconds (RFC 5861 / RFC 9111), when syntactically valid.
    pub stale_while_revalidate_secs: Option<u64>,
    /// `stale-if-error` delta-seconds (RFC 5861 / RFC 9111), when syntactically valid.
    pub stale_if_error_secs: Option<u64>,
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
        } else if name.eq_ignore_ascii_case("stale-while-revalidate") {
            out.stale_while_revalidate_secs = parsed;
        } else if name.eq_ignore_ascii_case("stale-if-error") {
            out.stale_if_error_secs = parsed;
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
