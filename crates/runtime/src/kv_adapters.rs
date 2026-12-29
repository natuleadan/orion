//! External-KV adapters (`KvCacheAdapter` and `KvRateLimitAdapter`) with bounded
//! local degradation over a consumer-supplied [`KvConnectionPort`].

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(feature = "cache")]
use orion_contracts::CacheStore;
use orion_contracts::{BoxFuture, DomainError, ErrorKind, KvConnectionPort, RateLimitStore};

#[cfg(feature = "cache")]
use crate::cache::InMemoryCacheStore;
use crate::stores::InMemoryRateLimitStore;

/// Transient kinds degrade to the local fallback; permanent
/// rejections (invalid input, auth, wrong type) propagate typed.
fn degradable_error(error: &DomainError) -> bool {
    matches!(
        error.kind(),
        ErrorKind::Unavailable | ErrorKind::Timeout | ErrorKind::Internal
    )
}

/// [`CacheStore`] over a [`KvConnectionPort`] with bounded local fallback.
///
/// Requires the `cache` feature (the fallback store lives there).
/// `Ok` may mean "served by the local fallback only" after a
/// transient connection failure — no remote durability or
/// visibility is implied; retain an `Arc<KvCacheAdapter>` handle
/// alongside any `Arc<dyn CacheStore>` slot to observe
/// [`Self::degraded_ops`]. Permanent errors propagate typed.
#[cfg(feature = "cache")]
#[derive(Clone)]
pub struct KvCacheAdapter {
    kv: Arc<dyn KvConnectionPort>,
    fallback: InMemoryCacheStore,
    degraded: Arc<AtomicU64>,
}

#[cfg(feature = "cache")]
impl std::fmt::Debug for KvCacheAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KvCacheAdapter")
            .field("degraded_ops", &self.degraded.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "cache")]
impl KvCacheAdapter {
    /// Creates an adapter with an explicit bounded fallback.
    #[must_use]
    pub fn new(kv: Arc<dyn KvConnectionPort>, fallback: InMemoryCacheStore) -> Self {
        Self { kv, fallback, degraded: Arc::new(AtomicU64::new(0)) }
    }

    /// Creates an adapter with a default in-memory fallback (10,000 entries).
    #[must_use]
    pub fn with_local_fallback(kv: Arc<dyn KvConnectionPort>) -> Self {
        Self::new(kv, InMemoryCacheStore::new())
    }

    /// Number of degradation attempts (connection failures routed
    /// to the local fallback), counted before the fallback runs.
    #[must_use]
    pub fn degraded_ops(&self) -> u64 {
        self.degraded.load(Ordering::Relaxed)
    }

    fn degradable(error: &DomainError) -> bool {
        degradable_error(error)
    }

    fn note_degraded(&self) {
        self.degraded.fetch_add(1, Ordering::Relaxed);
    }
}

#[cfg(feature = "cache")]
impl CacheStore for KvCacheAdapter {
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, DomainError>> {
        Box::pin(async move {
            match self.kv.get(key).await {
                Ok(value) => Ok(value),
                Err(error) if Self::degradable(&error) => {
                    self.note_degraded();
                    self.fallback.get(key).await
                }
                Err(error) => Err(error),
            }
        })
    }

    fn set<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
        ttl_ms: u64,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move {
            if ttl_ms == 0 {
                match self.kv.delete(key).await {
                    Ok(_) => {}
                    Err(error) if Self::degradable(&error) => self.note_degraded(),
                    Err(error) => return Err(error),
                }
                return self.fallback.set(key, value, 0).await;
            }
            match self.kv.set(key, value, ttl_ms).await {
                Ok(()) => {
                    let _ = self.fallback.remove_key_sync(key);
                    Ok(())
                }
                Err(error) if Self::degradable(&error) => {
                    self.note_degraded();
                    self.fallback.set(key, value, ttl_ms).await
                }
                Err(error) => Err(error),
            }
        })
    }

    fn remove_by_prefix<'a>(
        &'a self,
        prefix: &'a str,
    ) -> BoxFuture<'a, Result<u64, DomainError>> {
        Box::pin(async move {
            let local = self.fallback.remove_by_prefix(prefix).await?;
            match self.kv.delete_prefix(prefix).await {
                Ok(count) => Ok(count.saturating_add(local)),
                Err(error) => {
                    if Self::degradable(&error) {
                        self.note_degraded();
                    }
                    Err(error)
                }
            }
        })
    }

    fn get_many<'a>(
        &'a self,
        keys: &'a [&'a str],
    ) -> BoxFuture<'a, Result<Vec<Option<Vec<u8>>>, DomainError>> {
        Box::pin(async move {
            match self.kv.get_many(keys).await {
                Ok(values) => Ok(values),
                Err(error) if Self::degradable(&error) => {
                    self.note_degraded();
                    let mut results = Vec::with_capacity(keys.len());
                    for key in keys {
                        results.push(self.fallback.get(key).await?);
                    }
                    Ok(results)
                }
                Err(error) => Err(error),
            }
        })
    }
}

/// [`RateLimitStore`] over a [`KvConnectionPort`] with local fallback.
#[derive(Clone)]
pub struct KvRateLimitAdapter {
    kv: Arc<dyn KvConnectionPort>,
    fallback: Arc<InMemoryRateLimitStore>,
    degraded: Arc<AtomicU64>,
}

impl std::fmt::Debug for KvRateLimitAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KvRateLimitAdapter")
            .field("degraded_ops", &self.degraded.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl KvRateLimitAdapter {
    /// Creates an adapter with an explicit local fallback counter.
    #[must_use]
    pub fn new(kv: Arc<dyn KvConnectionPort>, fallback: Arc<InMemoryRateLimitStore>) -> Self {
        Self { kv, fallback, degraded: Arc::new(AtomicU64::new(0)) }
    }

    /// Creates an adapter with a fresh capped local fallback counter
    /// (10,000 distinct keys, oldest evicted).
    #[must_use]
    pub fn with_local_fallback(kv: Arc<dyn KvConnectionPort>) -> Self {
        Self::new(kv, Arc::new(InMemoryRateLimitStore::new().with_max_entries(10_000)))
    }

    /// Number of degradation attempts (increments routed to the
    /// local fallback after a transient connection failure).
    #[must_use]
    pub fn degraded_ops(&self) -> u64 {
        self.degraded.load(Ordering::Relaxed)
    }
}

impl RateLimitStore for KvRateLimitAdapter {
    fn increment<'a>(
        &'a self,
        key: &'a str,
        window_ms: u64,
    ) -> BoxFuture<'a, Result<u64, DomainError>> {
        Box::pin(async move {
            match self.kv.incr(key, window_ms).await {
                Ok(count) => Ok(count),
                Err(error) if degradable_error(&error) => {
                    self.degraded.fetch_add(1, Ordering::Relaxed);
                    self.fallback.increment(key, window_ms).await
                }
                Err(error) => Err(error),
            }
        })
    }
}
