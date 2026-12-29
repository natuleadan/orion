//! External-KV connection adapters with bounded local degradation.
//!
//! [`InMemoryKvConnection`] is the reference [`KvConnectionPort`]
//! for tests and consumer doubles, enforcing entry count, per-value,
//! and cumulative byte ceilings with counted evictions.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use orion_contracts::{BoxFuture, DomainError, ErrorKind, KvConnectionPort};

#[path = "kv_adapters.rs"]
mod adapters;

#[cfg(feature = "cache")]
pub use adapters::KvCacheAdapter;
pub use adapters::KvRateLimitAdapter;

/// Default cumulative byte budget for [`InMemoryKvConnection`] (`64 MiB`).
pub const DEFAULT_KV_MAX_TOTAL_BYTES: usize = 64 * 1024 * 1024;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
}

fn lock_error(code: &'static str, message: &'static str) -> DomainError {
    DomainError::new(ErrorKind::Internal, code, message)
}

#[derive(Debug, Default)]
struct KvState {
    entries: BTreeMap<String, (Vec<u8>, u64)>,
    order: VecDeque<String>,
    total_bytes: usize,
    counters: BTreeMap<String, (u64, u64)>,
    counter_order: VecDeque<String>,
}

/// In-memory reference [`KvConnectionPort`] with TTL, anti-bomb entry/byte caps,
/// counted evictions, and fixed-window counters.
pub struct InMemoryKvConnection {
    state: Mutex<KvState>,
    max_entries: usize,
    max_value_bytes: usize,
    max_total_bytes: usize,
    evictions: AtomicU64,
}

impl std::fmt::Debug for InMemoryKvConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (entries, total_bytes, counters) = match self.state.lock() {
            Ok(guard) => (guard.entries.len(), guard.total_bytes, guard.counters.len()),
            Err(poisoned) => {
                let guard = poisoned.into_inner();
                (guard.entries.len(), guard.total_bytes, guard.counters.len())
            }
        };
        f.debug_struct("InMemoryKvConnection")
            .field("entries", &entries)
            .field("total_bytes", &total_bytes)
            .field("counters", &counters)
            .field("max_entries", &self.max_entries)
            .field("max_value_bytes", &self.max_value_bytes)
            .field("max_total_bytes", &self.max_total_bytes)
            .field("dropped_evictions", &self.dropped_evictions())
            .finish_non_exhaustive()
    }
}

impl Default for InMemoryKvConnection {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryKvConnection {
    /// Creates a connection with 10,000-entry, 1 MiB value, and 64 MiB cumulative byte caps.
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(10_000, 1_048_576)
    }

    /// Creates a connection with explicit entry and per-value anti-bomb limits.
    #[must_use]
    pub fn with_limits(max_entries: usize, max_value_bytes: usize) -> Self {
        Self {
            state: Mutex::new(KvState::default()),
            max_entries: max_entries.max(1),
            max_value_bytes,
            max_total_bytes: DEFAULT_KV_MAX_TOTAL_BYTES,
            evictions: AtomicU64::new(0),
        }
    }

    /// Overrides the cumulative key+value byte ceiling (default `64 MiB`).
    #[must_use]
    pub const fn with_max_total_bytes(mut self, max_total_bytes: usize) -> Self {
        self.max_total_bytes = max_total_bytes;
        self
    }

    /// Returns the number of stored value entries.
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

    /// Returns cumulative key+value bytes currently retained.
    #[must_use]
    pub fn total_bytes(&self) -> usize {
        match self.state.lock() {
            Ok(guard) => guard.total_bytes,
            Err(poisoned) => poisoned.into_inner().total_bytes,
        }
    }

    /// Returns total entries evicted due to entry or cumulative byte caps.
    #[must_use]
    pub fn dropped_evictions(&self) -> u64 {
        self.evictions.load(Ordering::Acquire)
    }

    fn get_locked(state: &mut KvState, key: &str) -> Option<Vec<u8>> {
        let (value, expires_at) = state.entries.get(key)?;
        if *expires_at != 0 && now_ms() >= *expires_at {
            if let Some((removed, _)) = state.entries.remove(key) {
                state.total_bytes = state
                    .total_bytes
                    .saturating_sub(key.len().saturating_add(removed.len()));
            }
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
            let entry_bytes = key.len().saturating_add(value.len());
            if value.len() > self.max_value_bytes || entry_bytes > self.max_total_bytes {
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
            if let Some((prev, _)) = state.entries.remove(key) {
                state.total_bytes = state
                    .total_bytes
                    .saturating_sub(key.len().saturating_add(prev.len()));
            }
            state.order.retain(|candidate| candidate != key);
            state.order.push_back(key.to_string());
            state.entries.insert(key.to_string(), (value.to_vec(), expires_at));
            state.total_bytes = state.total_bytes.saturating_add(entry_bytes);
            while state.entries.len() > self.max_entries || state.total_bytes > self.max_total_bytes {
                let Some(oldest) = state.order.pop_front() else {
                    break;
                };
                if let Some((removed, _)) = state.entries.remove(&oldest) {
                    state.total_bytes = state
                        .total_bytes
                        .saturating_sub(oldest.len().saturating_add(removed.len()));
                    self.evictions.fetch_add(1, Ordering::AcqRel);
                }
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
            let removed = state.entries.remove(key);
            if let Some((val, _)) = removed {
                state.total_bytes = state
                    .total_bytes
                    .saturating_sub(key.len().saturating_add(val.len()));
                state.order.retain(|candidate| candidate != key);
                Ok(true)
            } else {
                Ok(false)
            }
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
                if let Some((val, _)) = state.entries.remove(key) {
                    state.total_bytes = state
                        .total_bytes
                        .saturating_sub(key.len().saturating_add(val.len()));
                }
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

#[cfg(test)]
mod byte_cap_tests {
    use core::future::Future;
    use core::task::{Context, Poll, Waker};

    use orion_contracts::{ErrorKind, KvConnectionPort};

    use super::InMemoryKvConnection;

    fn poll_ready<F: Future>(fut: F) -> F::Output {
        let mut pinned = core::pin::pin!(fut);
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        match pinned.as_mut().poll(&mut cx) {
            Poll::Ready(out) => out,
            Poll::Pending => panic!("in-memory kv future must complete immediately"),
        }
    }

    #[test]
    fn enforces_cumulative_byte_cap_anti_thrash_and_reclaims_bytes_on_delete() {
        let kv = InMemoryKvConnection::with_limits(100, 100).with_max_total_bytes(16);
        poll_ready(kv.set("k1", b"123456", 0)).expect("8 bytes");
        poll_ready(kv.set("k2", b"abcdef", 0)).expect("16 bytes");
        assert_eq!(kv.total_bytes(), 16);
        assert_eq!(kv.dropped_evictions(), 0);

        // Oversized entry (> max_total_bytes) rejected without evicting live entries.
        let err = poll_ready(kv.set("k3", b"01234567890123456", 0)).expect_err("too large");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_eq!(kv.len(), 2);
        assert_eq!(kv.dropped_evictions(), 0);

        // Inserting k3 (8 bytes) evicts oldest k1 to stay within 16 bytes.
        poll_ready(kv.set("k3", b"zzzzzz", 0)).expect("evicts k1");
        assert_eq!(kv.total_bytes(), 16);
        assert_eq!(kv.dropped_evictions(), 1);
        assert_eq!(poll_ready(kv.get("k1")).expect("get k1"), None);

        // Overwrite adjusts total_bytes without drift.
        poll_ready(kv.set("k2", b"xy", 0)).expect("shrink k2");
        assert_eq!(kv.total_bytes(), 12);

        // Delete & delete_prefix reclaim bytes to 0 without incrementing evictions.
        assert!(poll_ready(kv.delete("k2")).expect("del k2"));
        assert_eq!(poll_ready(kv.delete_prefix("k")).expect("del prefix"), 1);
        assert_eq!(kv.total_bytes(), 0);
        assert_eq!(kv.dropped_evictions(), 1);
    }
}
