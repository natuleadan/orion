//! Single-process loading cache supporting stale-while-revalidate windows and failure backoff (`std`).

use std::collections::BTreeMap;
use std::sync::Mutex;

/// Configuration for [`LoadingCache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadingCacheConfig {
    /// Maximum cached entries (`>= 1`).
    pub max_entries: usize,
    /// Fresh lifetime in milliseconds after a successful load.
    pub fresh_ttl_ms: u64,
    /// Additional stale-while-revalidate grace window in milliseconds after `fresh_ttl_ms`.
    pub stale_ms: u64,
    /// Backoff window in milliseconds after a failed load before retrying the backend.
    pub negative_retry_ms: u64,
}

impl LoadingCacheConfig {
    /// Creates a bounded loading cache configuration.
    #[must_use]
    pub const fn new(
        max_entries: usize,
        fresh_ttl_ms: u64,
        stale_ms: u64,
        negative_retry_ms: u64,
    ) -> Self {
        Self {
            max_entries,
            fresh_ttl_ms,
            stale_ms,
            negative_retry_ms,
        }
    }
}

/// Outcome of a [`LoadingCache::get_or_load`] call.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LoadingOutcome<V> {
    /// Returned from an unexpired cache slot without invoking the loader.
    Fresh(V),
    /// Served from a stale entry during SWR window (either while in negative backoff or after refresh failure).
    Stale(V),
    /// Freshly loaded from the backend loader.
    Loaded(V),
}

impl<V> LoadingOutcome<V> {
    /// Unwraps the contained value regardless of freshness state.
    #[must_use]
    pub fn into_inner(self) -> V {
        match self {
            Self::Fresh(v) | Self::Stale(v) | Self::Loaded(v) => v,
        }
    }
}

/// Error returned by [`LoadingCache::get_or_load`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LoadError<E> {
    /// Backend loader returned an error and no usable stale value was available.
    Loader(E),
    /// Key is inside its negative-retry backoff window with no stale fallback.
    NegativeBackoff,
    /// Internal cache lock was poisoned.
    LockPoisoned,
}

impl<E: core::fmt::Display> core::fmt::Display for LoadError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Loader(err) => write!(f, "loading cache backend error: {err}"),
            Self::NegativeBackoff => f.write_str("loading cache key in negative retry backoff"),
            Self::LockPoisoned => f.write_str("loading cache internal lock poisoned"),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for LoadError<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Loader(err) => Some(err),
            Self::NegativeBackoff | Self::LockPoisoned => None,
        }
    }
}

/// Cumulative observability counters for [`LoadingCache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LoadingStats {
    /// Fresh cache hits.
    pub fresh_hits: u64,
    /// Stale-while-revalidate fallback hits.
    pub stale_hits: u64,
    /// Successful backend loads.
    pub loads: u64,
    /// Backend loader errors.
    pub load_errors: u64,
    /// Calls short-circuited by negative-failure backoff.
    pub negative_hits: u64,
}

#[derive(Debug, Clone)]
struct Slot<V> {
    value: Option<V>,
    fresh_until_ms: u64,
    stale_until_ms: u64,
    retry_after_ms: u64,
    touched_seq: u64,
}

#[derive(Debug)]
struct Inner<K, V> {
    entries: BTreeMap<K, Slot<V>>,
    seq: u64,
    stats: LoadingStats,
}

/// Bounded loading cache with Stale-While-Revalidate and negative-failure backoff.
#[derive(Debug)]
pub struct LoadingCache<K, V> {
    config: LoadingCacheConfig,
    inner: Mutex<Inner<K, V>>,
}

impl<K, V> LoadingCache<K, V>
where
    K: Ord + Clone,
    V: Clone,
{
    /// Creates a new [`LoadingCache`] from `config`.
    #[must_use]
    pub fn new(config: LoadingCacheConfig) -> Self {
        Self {
            config: LoadingCacheConfig {
                max_entries: config.max_entries.max(1),
                ..config
            },
            inner: Mutex::new(Inner {
                entries: BTreeMap::new(),
                seq: 0,
                stats: LoadingStats::default(),
            }),
        }
    }

    /// Returns a snapshot of [`LoadingStats`].
    #[must_use]
    pub fn stats(&self) -> LoadingStats {
        self.inner.lock().map_or_else(|_| LoadingStats::default(), |g| g.stats)
    }

    /// Returns a fresh or stale value at `now_ms`, invoking `loader` when refresh is due.
    ///
    /// # Errors
    ///
    /// Returns [`LoadError::NegativeBackoff`] when within the failure backoff window without
    /// a usable stale entry, [`LoadError::Loader`] when `loader` fails without a stale fallback,
    /// or [`LoadError::LockPoisoned`] if the internal lock is poisoned.
    pub fn get_or_load<E, F>(&self, key: &K, now_ms: u64, loader: F) -> Result<LoadingOutcome<V>, LoadError<E>>
    where
        F: FnOnce(&K) -> Result<V, E>,
    {
        let stale_fallback: Option<V> = {
            let mut guard = self.inner.lock().map_err(|_p| LoadError::LockPoisoned)?;
            let inner = &mut *guard;
            inner.seq = inner.seq.saturating_add(1);
            let seq = inner.seq;
            if let Some(slot) = inner.entries.get_mut(key) {
                slot.touched_seq = seq;
                if now_ms < slot.fresh_until_ms
                    && let Some(val) = slot.value.clone()
                {
                    inner.stats.fresh_hits = inner.stats.fresh_hits.saturating_add(1);
                    return Ok(LoadingOutcome::Fresh(val));
                }
                let in_backoff = now_ms < slot.retry_after_ms;
                let has_stale = now_ms < slot.stale_until_ms;
                if in_backoff {
                    inner.stats.negative_hits = inner.stats.negative_hits.saturating_add(1);
                    if has_stale
                        && let Some(val) = slot.value.clone()
                    {
                        inner.stats.stale_hits = inner.stats.stale_hits.saturating_add(1);
                        return Ok(LoadingOutcome::Stale(val));
                    }
                    return Err(LoadError::NegativeBackoff);
                }
                if has_stale {
                    slot.value.clone()
                } else {
                    None
                }
            } else {
                None
            }
        };

        // Run loader outside the mutex so slow backends never stall other keys.
        match loader(key) {
            Ok(value) => {
                let mut guard = self.inner.lock().map_err(|_p| LoadError::LockPoisoned)?;
                guard.seq = guard.seq.saturating_add(1);
                let seq = guard.seq;
                if !guard.entries.contains_key(key) && guard.entries.len() >= self.config.max_entries {
                    evict_oldest(&mut guard.entries);
                }
                let fresh_until_ms = now_ms.saturating_add(self.config.fresh_ttl_ms);
                let stale_until_ms = fresh_until_ms.saturating_add(self.config.stale_ms);
                guard.entries.insert(
                    key.clone(),
                    Slot {
                        value: Some(value.clone()),
                        fresh_until_ms,
                        stale_until_ms,
                        retry_after_ms: 0,
                        touched_seq: seq,
                    },
                );
                guard.stats.loads = guard.stats.loads.saturating_add(1);
                Ok(LoadingOutcome::Loaded(value))
            }
            Err(err) => {
                let mut guard = self.inner.lock().map_err(|_p| LoadError::LockPoisoned)?;
                guard.seq = guard.seq.saturating_add(1);
                let seq = guard.seq;
                guard.stats.load_errors = guard.stats.load_errors.saturating_add(1);
                let retry_after_ms = now_ms.saturating_add(self.config.negative_retry_ms);
                if let Some(slot) = guard.entries.get_mut(key) {
                    slot.retry_after_ms = retry_after_ms;
                    slot.touched_seq = seq;
                } else {
                    if guard.entries.len() >= self.config.max_entries {
                        evict_oldest(&mut guard.entries);
                    }
                    guard.entries.insert(
                        key.clone(),
                        Slot {
                            value: None,
                            fresh_until_ms: 0,
                            stale_until_ms: 0,
                            retry_after_ms,
                            touched_seq: seq,
                        },
                    );
                }
                if let Some(stale) = stale_fallback {
                    guard.stats.stale_hits = guard.stats.stale_hits.saturating_add(1);
                    Ok(LoadingOutcome::Stale(stale))
                } else {
                    Err(LoadError::Loader(err))
                }
            }
        }
    }
}

fn evict_oldest<K: Ord + Clone, V>(entries: &mut BTreeMap<K, Slot<V>>) {
    let victim = entries
        .iter()
        .min_by_key(|(_, slot)| slot.touched_seq)
        .map(|(k, _)| k.clone());
    if let Some(key) = victim {
        let _ = entries.remove(&key);
    }
}

#[cfg(test)]
mod tests {
    use super::{LoadError, LoadingCache, LoadingCacheConfig, LoadingOutcome};

    #[test]
    fn swr_serves_stale_on_refresh_error_and_honors_negative_backoff() {
        let cache = LoadingCache::<&str, u32>::new(LoadingCacheConfig::new(16, 100, 200, 50));

        // Initial load at t=0.
        let v1 = cache.get_or_load(&"k", 0, |_| Ok::<_, &str>(10)).expect("load");
        assert_eq!(v1, LoadingOutcome::Loaded(10));

        // Fresh hit at t=50.
        let v2 = cache.get_or_load(&"k", 50, |_| Err("must not call")).expect("fresh");
        assert_eq!(v2, LoadingOutcome::Fresh(10));

        // Stale window at t=150; loader fails -> serves stale & arms 50ms backoff.
        let v3 = cache.get_or_load(&"k", 150, |_| Err("backend down")).expect("stale");
        assert_eq!(v3, LoadingOutcome::Stale(10));

        // Inside backoff window at t=170 -> serves stale without invoking loader.
        let mut called = false;
        let v4 = cache
            .get_or_load(&"k", 170, |_| {
                called = true;
                Ok::<_, &str>(99)
            })
            .expect("backoff stale");
        assert_eq!(v4, LoadingOutcome::Stale(10));
        assert!(!called, "negative backoff must suppress backend call");

        // After backoff window at t=210 -> loader recovers.
        let v5 = cache.get_or_load(&"k", 210, |_| Ok::<_, &str>(20)).expect("recovered");
        assert_eq!(v5, LoadingOutcome::Loaded(20));

        // Cold miss failure arms negative backoff without stale fallback.
        assert_eq!(cache.get_or_load(&"miss", 220, |_| Err("boom")), Err(LoadError::Loader("boom")));
        assert_eq!(
            cache.get_or_load(&"miss", 230, |_| Ok::<_, &str>(1)),
            Err(LoadError::NegativeBackoff)
        );
    }
}
