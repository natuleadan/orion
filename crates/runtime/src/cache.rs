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

/// Returns `false` when response/request carries `Authorization`, `Set-Cookie`, `no-store`, or non-2xx/3xx.
pub fn is_http_response_cacheable(meta: HttpCacheMetadata<'_>) -> bool {
    if meta.has_authorization || meta.has_set_cookie || meta.status >= 400 {
        return false;
    }
    let lower = meta.cache_control.to_ascii_lowercase();
    !lower.contains("no-store") && !lower.contains("private")
}

#[path = "cache_tiered.rs"]
mod tiered_impl;

pub use tiered_impl::{CacheRead, CacheSource, TieredCache, apply_ttl_jitter};
