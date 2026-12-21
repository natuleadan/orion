//! In-memory byte-KV store and its `CacheStore` adapter (see `super`).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use orion_contracts::{BoxFuture, ByteKvStore, CacheStore, Clock, DomainError};

use super::SystemWallClock;

/// Stored byte-KV entry: value plus optional expiry instant.
type ByteKvEntry = (Vec<u8>, Option<u64>, u64);

/// Bounded in-memory [`ByteKvStore`] driven by an injectable [`Clock`].
#[derive(Clone)]
pub struct InMemoryByteKvStore {
    entries: Arc<Mutex<BTreeMap<String, ByteKvEntry>>>,
    clock: Arc<dyn Clock + Send + Sync>,
    max_entries: usize,
    seq: Arc<AtomicU64>,
}

impl std::fmt::Debug for InMemoryByteKvStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InMemoryByteKvStore").field("max_entries", &self.max_entries).finish_non_exhaustive()
    }
}

impl Default for InMemoryByteKvStore {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryByteKvStore {
    /// Creates a store backed by the system wall clock and a 10,000-entry cap.
    #[must_use]
    pub fn new() -> Self {
        Self::with_clock(Arc::new(SystemWallClock), 10_000)
    }

    /// Creates a store with an explicit [`Clock`] and capacity.
    #[must_use]
    pub fn with_clock(clock: Arc<dyn Clock + Send + Sync>, max_entries: usize) -> Self {
        Self { entries: Arc::new(Mutex::new(BTreeMap::new())), clock, max_entries: max_entries.max(1), seq: Arc::new(AtomicU64::new(0)) }
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.clock.now().to_unix_millis().unwrap_or(0).max(0)).unwrap_or(0)
    }

    fn locked(&self) -> Result<std::sync::MutexGuard<'_, BTreeMap<String, ByteKvEntry>>, DomainError> {
        self.entries.lock().map_err(|_e| DomainError::new(orion_contracts::ErrorKind::Internal, "BYTE_KV_LOCK", "lock poisoned"))
    }
}

impl ByteKvStore for InMemoryByteKvStore {
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, DomainError>> {
        Box::pin(async move {
            let now = self.now_ms();
            let mut guard = self.locked()?;
            match guard.get_mut(key) {
                Some((value, expiry, last_access)) if expiry.is_none_or(|at| now < at) => {
                    *last_access = self.seq.fetch_add(1, Ordering::Relaxed).saturating_add(1);
                    Ok(Some(value.clone()))
                }
                _ => {
                    guard.remove(key);
                    Ok(None)
                }
            }
        })
    }

    fn set<'a>(&'a self, key: &'a str, value: &'a [u8], ttl_ms: u64) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move {
            let now = self.now_ms();
            let expiry = (ttl_ms != 0).then(|| now.saturating_add(ttl_ms));
            let mut guard = self.locked()?;
            if !guard.contains_key(key) && guard.len() >= self.max_entries {
                guard.retain(|_, (_value, at, _seq)| at.is_none_or(|expiry| now < expiry));
                if guard.len() >= self.max_entries
                    && let Some(victim) = guard.iter().min_by_key(|(_key, entry)| entry.2).map(|(victim, _entry)| victim.clone())
                {
                    guard.remove(&victim);
                }
            }
            guard.insert(
                String::from(key),
                (value.to_vec(), expiry, self.seq.fetch_add(1, Ordering::Relaxed).saturating_add(1)),
            );
            Ok(())
        })
    }

    fn delete<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<bool, DomainError>> {
        Box::pin(async move { Ok(self.locked()?.remove(key).is_some()) })
    }

    fn delete_by_prefix<'a>(&'a self, prefix: &'a str) -> BoxFuture<'a, Result<usize, DomainError>> {
        Box::pin(async move {
            let mut guard = self.locked()?;
            let before = guard.len();
            guard.retain(|key, _entry| !key.starts_with(prefix));
            Ok(before - guard.len())
        })
    }
}

/// [`CacheStore`] adapter over any [`ByteKvStore`], translating the
/// cache TTL convention (`0` expires immediately) onto the byte-KV
/// convention (`0` persists).
#[derive(Clone)]
pub struct ByteKvCacheStore {
    inner: Arc<dyn ByteKvStore>,
}

impl std::fmt::Debug for ByteKvCacheStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ByteKvCacheStore").finish_non_exhaustive()
    }
}

impl ByteKvCacheStore {
    /// Wraps a byte-KV store as a cache store.
    #[must_use]
    pub fn new(inner: Arc<dyn ByteKvStore>) -> Self {
        Self { inner }
    }
}

impl CacheStore for ByteKvCacheStore {
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, DomainError>> {
        self.inner.get(key)
    }

    fn set<'a>(&'a self, key: &'a str, value: &'a [u8], ttl_ms: u64) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move {
            if ttl_ms == 0 {
                self.inner.delete(key).await?;
            } else {
                self.inner.set(key, value, ttl_ms).await?;
            }
            Ok(())
        })
    }

    fn remove_by_prefix<'a>(&'a self, prefix: &'a str) -> BoxFuture<'a, Result<u64, DomainError>> {
        Box::pin(async move { Ok(u64::try_from(self.inner.delete_by_prefix(prefix).await?).unwrap_or(u64::MAX)) })
    }
}

#[cfg(test)]
mod byte_kv_tests {
    use super::*;
    use orion_contracts::Clock;

    #[derive(Debug)]
    struct ManualClock(std::sync::atomic::AtomicI64);

    impl Clock for ManualClock {
        fn now(&self) -> orion_contracts::Timestamp {
            orion_contracts::Timestamp::from_unix_millis(self.0.load(std::sync::atomic::Ordering::SeqCst))
        }
    }

    #[tokio::test]
    async fn byte_kv_roundtrip_expiry_and_clear() {
        let clock = Arc::new(ManualClock(std::sync::atomic::AtomicI64::new(1_000)));
        let dyn_clock: Arc<dyn Clock + Send + Sync> = Arc::<ManualClock>::clone(&clock);
        let store = InMemoryByteKvStore::with_clock(Arc::clone(&dyn_clock), 4);
        store.set("k", b"v", 500).await.expect("set");
        assert_eq!(store.get("k").await.expect("get").as_deref(), Some(b"v".as_slice()));
        clock.0.store(2_000, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(store.get("k").await.expect("expired read"), None);
        store.set("persist", b"p", 0).await.expect("set persist");
        clock.0.store(9_999_999, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(store.get("persist").await.expect("persist").as_deref(), Some(b"p".as_slice()));
        assert_eq!(store.delete_by_prefix("per").await.expect("prefix"), 1);
        store.set("a", b"1", 0).await.expect("set a");
        store.clear().await.expect("clear");
        assert_eq!(store.get("a").await.expect("cleared"), None);
    }

    #[tokio::test]
    async fn cache_adapter_translates_zero_ttl_to_delete() {
        let inner: Arc<dyn ByteKvStore> = Arc::new(InMemoryByteKvStore::new());
        let cache = ByteKvCacheStore::new(Arc::clone(&inner));
        cache.set("k", b"v", 60_000).await.expect("set");
        assert_eq!(cache.get("k").await.expect("get").as_deref(), Some(b"v".as_slice()));
        cache.set("k", b"v2", 0).await.expect("zero ttl deletes");
        assert_eq!(cache.get("k").await.expect("gone"), None);
        cache.set("pre:1", b"x", 60_000).await.expect("set prefixed");
        cache.set("pre:2", b"x", 60_000).await.expect("set prefixed 2");
        assert_eq!(cache.remove_by_prefix("pre:").await.expect("prefix remove"), 2);
    }
}
