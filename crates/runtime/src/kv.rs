//! External-KV connection adapters with bounded local degradation.
//!
//! [`InMemoryKvConnection`] is the reference [`KvConnectionPort`]
//! for tests and consumer doubles. Fallbacks are separate bounded
//! in-memory stores owned by each adapter.
//! [`KvCacheAdapter`] and [`KvRateLimitAdapter`] connect the
//! consumer-supplied connection behind the `CacheStore` /
//! `RateLimitStore` ports: transient connection failures degrade
//! to a bounded in-memory fallback (counted, never a fabricated
//! hit or remote success); permanent rejections propagate typed.
//! The concrete network client is consumer code.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use orion_contracts::{BoxFuture, DomainError, ErrorKind, KvConnectionPort, RateLimitStore};
#[cfg(feature = "cache")]
use orion_contracts::CacheStore;

#[cfg(feature = "cache")]
use crate::cache::InMemoryCacheStore;
use crate::stores::InMemoryRateLimitStore;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
}

/// Transient kinds degrade to the local fallback; permanent
/// rejections (invalid input, auth, wrong type) propagate typed.
fn degradable_error(error: &DomainError) -> bool {
    matches!(
        error.kind(),
        ErrorKind::Unavailable | ErrorKind::Timeout | ErrorKind::Internal
    )
}

fn lock_error(code: &'static str, message: &'static str) -> DomainError {
    DomainError::new(ErrorKind::Internal, code, message)
}

#[derive(Debug, Default)]
struct KvState {
    entries: BTreeMap<String, (Vec<u8>, u64)>,
    order: VecDeque<String>,
    counters: BTreeMap<String, (u64, u64)>,
    counter_order: VecDeque<String>,
}

/// In-memory reference [`KvConnectionPort`] with TTL, anti-bomb caps,
/// and fixed-window counters.
///
/// Values and counters live in disjoint namespaces in this reference
/// implementation; a real connection shares one namespace.
///
/// # Examples
///
/// ```
/// use std::future::Future;
/// use std::task::{Context, Poll, Waker};
///
/// use orion_contracts::KvConnectionPort;
/// use orion_runtime::InMemoryKvConnection;
///
/// fn block_on<F: Future>(future: F) -> F::Output {
///     let mut future = Box::pin(future);
///     let waker = Waker::noop();
///     let mut context = Context::from_waker(waker);
///     match future.as_mut().poll(&mut context) {
///         Poll::Ready(output) => output,
///         Poll::Pending => panic!("kv future must be immediately ready"),
///     }
/// }
///
/// let kv = InMemoryKvConnection::new();
/// block_on(kv.set("k", b"v", 0)).expect("stores");
/// assert_eq!(block_on(kv.get("k")).expect("reads").as_deref(), Some(b"v".as_slice()));
/// assert_eq!(block_on(kv.incr("hits", 60_000)).expect("increments"), 1);
/// assert_eq!(block_on(kv.incr("hits", 60_000)).expect("increments"), 2);
/// ```
pub struct InMemoryKvConnection {
    state: Mutex<KvState>,
    max_entries: usize,
    max_value_bytes: usize,
}

impl std::fmt::Debug for InMemoryKvConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (entries, counters) = match self.state.lock() {
            Ok(guard) => (guard.entries.len(), guard.counters.len()),
            Err(poisoned) => {
                let guard = poisoned.into_inner();
                (guard.entries.len(), guard.counters.len())
            }
        };
        f.debug_struct("InMemoryKvConnection")
            .field("entries", &entries)
            .field("counters", &counters)
            .field("max_entries", &self.max_entries)
            .field("max_value_bytes", &self.max_value_bytes)
            .finish()
    }
}

impl Default for InMemoryKvConnection {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryKvConnection {
    /// Creates a connection with a 10,000-entry cap and a 1 MiB value cap.
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(10_000, 1_048_576)
    }

    /// Creates a connection with explicit anti-bomb limits.
    #[must_use]
    pub fn with_limits(max_entries: usize, max_value_bytes: usize) -> Self {
        Self {
            state: Mutex::new(KvState::default()),
            max_entries: max_entries.max(1),
            max_value_bytes,
        }
    }

    /// Returns the number of stored value entries.
    ///
    /// Poison policy: fallible operations return `KV_LOCK` errors
    /// after poisoning (adapters degrade on them); this infallible
    /// observer recovers the guard for observability instead.
    #[must_use]
    pub fn len(&self) -> usize {
        match self.state.lock() {
            Ok(guard) => guard.entries.len(),
            Err(poisoned) => poisoned.into_inner().entries.len(),
        }
    }

    /// Returns whether no value entries are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn get_locked(state: &mut KvState, key: &str) -> Option<Vec<u8>> {
        let (value, expires_at) = state.entries.get(key)?;
        if *expires_at != 0 && now_ms() >= *expires_at {
            state.entries.remove(key);
            state.order.retain(|candidate| candidate != key);
            return None;
        }
        Some(value.clone())
    }
}

impl KvConnectionPort for InMemoryKvConnection {
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, DomainError>> {
        Box::pin(async move {
            let mut state = self
                .state
                .lock()
                .map_err(|_poisoned| lock_error("KV_LOCK", "kv connection lock poisoned"))?;
            Ok(Self::get_locked(&mut state, key))
        })
    }

    fn set<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
        ttl_ms: u64,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move {
            if value.len() > self.max_value_bytes {
                return Err(DomainError::new(
                    ErrorKind::InvalidInput,
                    "KV_VALUE_TOO_LARGE",
                    "value exceeds the connection size budget",
                ));
            }
            let mut state = self
                .state
                .lock()
                .map_err(|_poisoned| lock_error("KV_LOCK", "kv connection lock poisoned"))?;
            let expires_at = if ttl_ms == 0 { 0 } else { now_ms().saturating_add(ttl_ms) };
            // Dedup before push: re-inserted keys move to the newest
            // position and `order` never holds stale duplicates.
            state.order.retain(|candidate| candidate != key);
            state.order.push_back(key.to_string());
            state.entries.insert(key.to_string(), (value.to_vec(), expires_at));
            while state.entries.len() > self.max_entries {
                let Some(oldest) = state.order.pop_front() else {
                    break;
                };
                state.entries.remove(&oldest);
            }
            Ok(())
        })
    }

    fn delete<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<bool, DomainError>> {
        Box::pin(async move {
            let mut state = self
                .state
                .lock()
                .map_err(|_poisoned| lock_error("KV_LOCK", "kv connection lock poisoned"))?;
            let removed = state.entries.remove(key).is_some();
            state.order.retain(|candidate| candidate != key);
            Ok(removed)
        })
    }

    fn incr<'a>(
        &'a self,
        key: &'a str,
        window_ms: u64,
    ) -> BoxFuture<'a, Result<u64, DomainError>> {
        Box::pin(async move {
            let mut state = self
                .state
                .lock()
                .map_err(|_poisoned| lock_error("KV_LOCK", "kv connection lock poisoned"))?;
            let now = now_ms();
            if !state.counters.contains_key(key) {
                while state.counters.len() >= self.max_entries {
                    let Some(oldest) = state.counter_order.pop_front() else {
                        break;
                    };
                    state.counters.remove(&oldest);
                }
                state.counter_order.push_back(key.to_string());
            }
            let entry = state.counters.entry(key.to_string()).or_insert((now, 0));
            if now.saturating_sub(entry.0) >= window_ms.max(1) {
                *entry = (now, 0);
            }
            entry.1 = entry.1.saturating_add(1);
            Ok(entry.1)
        })
    }

    fn delete_prefix<'a>(
        &'a self,
        prefix: &'a str,
    ) -> BoxFuture<'a, Result<u64, DomainError>> {
        Box::pin(async move {
            let mut state = self
                .state
                .lock()
                .map_err(|_poisoned| lock_error("KV_LOCK", "kv connection lock poisoned"))?;
            let doomed: Vec<String> = state
                .entries
                .keys()
                .filter(|key| key.starts_with(prefix))
                .cloned()
                .collect();
            let count = u64::try_from(doomed.len()).unwrap_or(u64::MAX);
            for key in &doomed {
                state.entries.remove(key);
            }
            state.order.retain(|candidate| !candidate.starts_with(prefix));
            Ok(count)
        })
    }

    fn get_many<'a>(
        &'a self,
        keys: &'a [&'a str],
    ) -> BoxFuture<'a, Result<Vec<Option<Vec<u8>>>, DomainError>> {
        Box::pin(async move {
            let mut state = self
                .state
                .lock()
                .map_err(|_poisoned| lock_error("KV_LOCK", "kv connection lock poisoned"))?;
            Ok(keys.iter().map(|key| Self::get_locked(&mut state, key)).collect())
        })
    }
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
                // CacheStore semantics: zero expires immediately and
                // must never persist through the connection port
                // (whose zero means persist). Delete remotely, then
                // mirror the expired tombstone into the fallback.
                match self.kv.delete(key).await {
                    Ok(_) => {}
                    Err(error) if Self::degradable(&error) => self.note_degraded(),
                    Err(error) => return Err(error),
                }
                return self.fallback.set(key, value, 0).await;
            }
            match self.kv.set(key, value, ttl_ms).await {
                Ok(()) => {
                    // Supersede any stale fallback copy so a later
                    // outage cannot resurrect it.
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
            // Always purge the fallback: invalidation must not leave
            // overridable copies behind for the next outage.
            let local = self.fallback.remove_by_prefix(prefix).await?;
            match self.kv.delete_prefix(prefix).await {
                Ok(count) => Ok(count.saturating_add(local)),
                Err(error) => {
                    if Self::degradable(&error) {
                        self.note_degraded();
                    }
                    // Propagate: prefix deletion is idempotent and
                    // callers re-drive it (partial remote deletion
                    // stays possible after an error).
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
///
/// A transiently failed remote increment is never reported as a
/// remote success: the fallback counter enforces the quota locally
/// and the attempt is counted in [`Self::degraded_ops`]. `Ok` may
/// mean "counted locally only"; permanent errors propagate typed.
/// Retain an `Arc<KvRateLimitAdapter>` handle to observe the counter
/// when the adapter is erased behind `Arc<dyn RateLimitStore>`.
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
