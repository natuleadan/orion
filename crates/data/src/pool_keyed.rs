//! Keyed bounded resource pool with `idle_ttl_ms`, `max_lifetime_ms`, `PoolStats`,
//! and immediate empty-bucket pruning (`no_std` + `alloc`).

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::ops::{Deref, DerefMut};

use orion_contracts::{DomainError, ErrorKind};

use crate::lock::{Lock, LockFactory};
use crate::pool_stats::{PoolLifecycleConfig, PoolStats};

#[derive(Debug)]
struct IdleSlot<T> {
    item: T,
    created_at_ms: u64,
    returned_at_ms: u64,
}

#[derive(Debug)]
struct KeyBucket<T> {
    idle: Vec<IdleSlot<T>>,
    in_use: usize,
}

impl<T> KeyBucket<T> {
    const fn new() -> Self {
        Self {
            idle: Vec::new(),
            in_use: 0,
        }
    }
}

#[derive(Debug)]
struct KeyedState<K, T> {
    buckets: BTreeMap<K, KeyBucket<T>>,
    total_idle: usize,
    total_in_use: usize,
    stats: PoolStats,
}

struct KeyedInner<K, T, F, L: LockFactory> {
    max_total: usize,
    max_per_key: usize,
    max_keys: usize,
    lifecycle: PoolLifecycleConfig,
    factory: F,
    state: L::Lock<KeyedState<K, T>>,
}

/// Multi-key bounded resource pool with global/per-key caps, TTL/lifetime eviction,
/// and automatic pruning of empty key buckets.
pub struct KeyedResourcePool<K, T, F, L: LockFactory> {
    inner: Arc<KeyedInner<K, T, F, L>>,
}

impl<K, T, F, L: LockFactory> fmt::Debug for KeyedResourcePool<K, T, F, L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyedResourcePool")
            .field("max_total", &self.inner.max_total)
            .field("max_per_key", &self.inner.max_per_key)
            .field("max_keys", &self.inner.max_keys)
            .finish_non_exhaustive()
    }
}

impl<K, T, F, L: LockFactory> Clone for KeyedResourcePool<K, T, F, L> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<K, T, F, L> KeyedResourcePool<K, T, F, L>
where
    K: Ord + Clone,
    F: Fn(&K) -> T,
    L: LockFactory,
{
    /// Creates a keyed resource pool bounded by `max_total`, `max_per_key`, and `max_keys`.
    #[must_use]
    pub fn new(
        max_total: usize,
        max_per_key: usize,
        max_keys: usize,
        lifecycle: PoolLifecycleConfig,
        factory: F,
    ) -> Self {
        let cap_total = max_total.max(1);
        let cap_per_key = max_per_key.clamp(1, cap_total);
        let cap_keys = max_keys.max(1);
        Self {
            inner: Arc::new(KeyedInner {
                max_total: cap_total,
                max_per_key: cap_per_key,
                max_keys: cap_keys,
                lifecycle,
                factory,
                state: L::Lock::new(KeyedState {
                    buckets: BTreeMap::new(),
                    total_idle: 0,
                    total_in_use: 0,
                    stats: PoolStats {
                        max_sessions: cap_total,
                        ..PoolStats::default()
                    },
                }),
            }),
        }
    }

    /// Acquires a resource for `key` at monotonic `now_ms`, reusing a live idle entry or creating one.
    ///
    /// Returns `Ok(None)` when `max_total`, `max_per_key`, or `max_keys` is reached.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Internal`] if the pool lock is poisoned.
    pub fn try_acquire_at(
        &self,
        key: K,
        now_ms: u64,
    ) -> Result<Option<KeyedPoolPermit<K, T, F, L>>, DomainError> {
        let mut stale_drops: Vec<T> = Vec::new();
        let acquired = {
            let mut guard = self.inner.state.lock().map_err(|_p| poisoned_err())?;
            let state = &mut *guard;
            let lifecycle = self.inner.lifecycle;

            if let Some(bucket) = state.buckets.get_mut(&key) {
                while let Some(slot) = bucket.idle.pop() {
                    state.total_idle = state.total_idle.saturating_sub(1);
                    if exceeded_lifetime_limit(slot.created_at_ms, now_ms, lifecycle) {
                        state.stats.lifetime_evictions = state.stats.lifetime_evictions.saturating_add(1);
                        stale_drops.push(slot.item);
                        continue;
                    }
                    if exceeded_idle_limit(slot.returned_at_ms, now_ms, lifecycle) {
                        state.stats.idle_evictions = state.stats.idle_evictions.saturating_add(1);
                        stale_drops.push(slot.item);
                        continue;
                    }
                    bucket.in_use += 1;
                    state.total_in_use += 1;
                    state.stats.hits = state.stats.hits.saturating_add(1);
                    return Ok(Some(KeyedPoolPermit {
                        pool: self.clone(),
                        key,
                        item: Some(slot.item),
                        created_at_ms: slot.created_at_ms,
                    }));
                }
            }

            // Prune bucket if draining expired idle slots left it completely empty.
            let should_prune_empty = state
                .buckets
                .get(&key)
                .is_some_and(|b| b.idle.is_empty() && b.in_use == 0);
            if should_prune_empty {
                let _ = state.buckets.remove(&key);
            }

            // No reusable idle entry; check caps before allocating a fresh resource.
            let key_exists = state.buckets.contains_key(&key);
            if !key_exists && state.buckets.len() >= self.inner.max_keys {
                state.stats.full_rejections = state.stats.full_rejections.saturating_add(1);
                None
            } else {
                let per_key_in_use = state.buckets.get(&key).map_or(0, |b| b.in_use);
                if state.total_in_use >= self.inner.max_total || per_key_in_use >= self.inner.max_per_key {
                    state.stats.full_rejections = state.stats.full_rejections.saturating_add(1);
                    None
                } else {
                    let bucket = state.buckets.entry(key.clone()).or_insert_with(KeyBucket::new);
                    bucket.in_use += 1;
                    state.total_in_use += 1;
                    state.stats.misses = state.stats.misses.saturating_add(1);
                    Some(now_ms)
                }
            }
        };
        drop(stale_drops);

        let Some(created_at_ms) = acquired else {
            return Ok(None);
        };
        let item = (self.inner.factory)(&key);
        Ok(Some(KeyedPoolPermit {
            pool: self.clone(),
            key,
            item: Some(item),
            created_at_ms,
        }))
    }

    /// Evicts expired idle entries across all keys at `now_ms`, pruning empty buckets.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Internal`] if the pool lock is poisoned.
    pub fn evict_expired(&self, now_ms: u64) -> Result<usize, DomainError> {
        let mut dropped: Vec<T> = Vec::new();
        {
            let mut guard = self.inner.state.lock().map_err(|_p| poisoned_err())?;
            let lifecycle = self.inner.lifecycle;
            let mut empty_keys = Vec::new();
            let mut removed_idle = 0_usize;
            let mut ev_life = 0_u64;
            let mut ev_idle = 0_u64;

            for (key, bucket) in &mut guard.buckets {
                let mut kept = Vec::with_capacity(bucket.idle.len());
                for slot in bucket.idle.drain(..) {
                    if exceeded_lifetime_limit(slot.created_at_ms, now_ms, lifecycle) {
                        ev_life = ev_life.saturating_add(1);
                        removed_idle += 1;
                        dropped.push(slot.item);
                    } else if kept.len() >= lifecycle.min_idle
                        && exceeded_idle_limit(slot.returned_at_ms, now_ms, lifecycle)
                    {
                        ev_idle = ev_idle.saturating_add(1);
                        removed_idle += 1;
                        dropped.push(slot.item);
                    } else {
                        kept.push(slot);
                    }
                }
                bucket.idle = kept;
                if bucket.idle.is_empty() && bucket.in_use == 0 {
                    empty_keys.push(key.clone());
                }
            }
            for key in empty_keys {
                let _ = guard.buckets.remove(&key);
            }
            guard.total_idle = guard.total_idle.saturating_sub(removed_idle);
            guard.stats.lifetime_evictions = guard.stats.lifetime_evictions.saturating_add(ev_life);
            guard.stats.idle_evictions = guard.stats.idle_evictions.saturating_add(ev_idle);
        }
        let evicted = dropped.len();
        drop(dropped);
        Ok(evicted)
    }

    /// Counts non-empty key partitions currently held by the pool.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Internal`] if the pool lock is poisoned.
    pub fn tracked_keys(&self) -> Result<usize, DomainError> {
        let guard = self.inner.state.lock().map_err(|_p| poisoned_err())?;
        Ok(guard.buckets.len())
    }

    /// Returns a snapshot of [`PoolStats`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Internal`] if the pool lock is poisoned.
    pub fn stats(&self) -> Result<PoolStats, DomainError> {
        let guard = self.inner.state.lock().map_err(|_p| poisoned_err())?;
        Ok(PoolStats {
            idle: guard.total_idle,
            in_use: guard.total_in_use,
            ..guard.stats
        })
    }

    fn return_item(&self, key: &K, item: T, created_at_ms: u64, now_ms: Option<u64>) {
        let mut drop_outside: Option<T> = None;
        if let Ok(mut guard) = self.inner.state.lock() {
            let state = &mut *guard;
            state.total_in_use = state.total_in_use.saturating_sub(1);
            let expired = now_ms.is_some_and(|now| {
                exceeded_lifetime_limit(created_at_ms, now, self.inner.lifecycle)
            });
            let should_keep = !expired
                && state.total_idle.saturating_add(state.total_in_use) < self.inner.max_total;
            let mut prune_key = false;
            if let Some(bucket) = state.buckets.get_mut(key) {
                bucket.in_use = bucket.in_use.saturating_sub(1);
                if should_keep && bucket.idle.len() < self.inner.max_per_key {
                    bucket.idle.push(IdleSlot {
                        item,
                        created_at_ms,
                        returned_at_ms: now_ms.unwrap_or(created_at_ms),
                    });
                    state.total_idle += 1;
                } else {
                    if expired {
                        state.stats.lifetime_evictions = state.stats.lifetime_evictions.saturating_add(1);
                    }
                    drop_outside = Some(item);
                }
                prune_key = bucket.idle.is_empty() && bucket.in_use == 0;
            } else {
                drop_outside = Some(item);
            }
            if prune_key {
                let _ = state.buckets.remove(key);
            }
        }
        drop(drop_outside);
    }

    fn discard_item(&self, key: &K, item: T) {
        if let Ok(mut guard) = self.inner.state.lock() {
            guard.total_in_use = guard.total_in_use.saturating_sub(1);
            guard.stats.discarded = guard.stats.discarded.saturating_add(1);
            let mut prune_key = false;
            if let Some(bucket) = guard.buckets.get_mut(key) {
                bucket.in_use = bucket.in_use.saturating_sub(1);
                prune_key = bucket.idle.is_empty() && bucket.in_use == 0;
            }
            if prune_key {
                let _ = guard.buckets.remove(key);
            }
        }
        drop(item);
    }
}

/// RAII permit for a resource checked out from [`KeyedResourcePool`].
pub struct KeyedPoolPermit<K, T, F, L: LockFactory>
where
    K: Ord + Clone,
    F: Fn(&K) -> T,
{
    pool: KeyedResourcePool<K, T, F, L>,
    key: K,
    item: Option<T>,
    created_at_ms: u64,
}

impl<K, T, F, L: LockFactory> fmt::Debug for KeyedPoolPermit<K, T, F, L>
where
    K: Ord + Clone + fmt::Debug,
    F: Fn(&K) -> T,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyedPoolPermit")
            .field("key", &self.key)
            .field("created_at_ms", &self.created_at_ms)
            .finish_non_exhaustive()
    }
}

impl<K, T, F, L: LockFactory> KeyedPoolPermit<K, T, F, L>
where
    K: Ord + Clone,
    F: Fn(&K) -> T,
{
    /// Returns the resource to the pool at monotonic `now_ms`, honoring `max_lifetime_ms`.
    pub fn release_at(mut self, now_ms: u64) {
        if let Some(item) = self.item.take() {
            self.pool.return_item(&self.key, item, self.created_at_ms, Some(now_ms));
        }
    }

    /// Discards a broken resource without returning it to the idle pool, pruning empty buckets.
    pub fn discard(mut self) {
        if let Some(item) = self.item.take() {
            self.pool.discard_item(&self.key, item);
        }
    }
}

impl<K, T, F, L: LockFactory> Drop for KeyedPoolPermit<K, T, F, L>
where
    K: Ord + Clone,
    F: Fn(&K) -> T,
{
    fn drop(&mut self) {
        if let Some(item) = self.item.take() {
            self.pool.return_item(&self.key, item, self.created_at_ms, None);
        }
    }
}

impl<K, T, F, L: LockFactory> Deref for KeyedPoolPermit<K, T, F, L>
where
    K: Ord + Clone,
    F: Fn(&K) -> T,
{
    type Target = T;

    fn deref(&self) -> &Self::Target {
        self.item.as_ref().expect("keyed permit holds item until drop")
    }
}

impl<K, T, F, L: LockFactory> DerefMut for KeyedPoolPermit<K, T, F, L>
where
    K: Ord + Clone,
    F: Fn(&K) -> T,
{
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.item.as_mut().expect("keyed permit holds item until drop")
    }
}

const fn exceeded_idle_limit(returned_at_ms: u64, now_ms: u64, cfg: PoolLifecycleConfig) -> bool {
    match cfg.idle_ttl_ms {
        Some(ttl) => now_ms.saturating_sub(returned_at_ms) >= ttl,
        None => false,
    }
}

const fn exceeded_lifetime_limit(created_at_ms: u64, now_ms: u64, cfg: PoolLifecycleConfig) -> bool {
    match cfg.max_lifetime_ms {
        Some(max) => now_ms.saturating_sub(created_at_ms) >= max,
        None => false,
    }
}

const fn poisoned_err() -> DomainError {
    DomainError::new(ErrorKind::Internal, "POOL_LOCK_POISONED", "keyed pool lock poisoned")
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use super::KeyedResourcePool;
    use crate::lock::StdFactory;
    use crate::pool_stats::PoolLifecycleConfig;

    #[test]
    fn keyed_pool_enforces_lifecycle_stats_and_prunes_empty_buckets() {
        let next = AtomicUsize::new(0);
        let pool: KeyedResourcePool<&str, usize, _, StdFactory> = KeyedResourcePool::new(
            4,
            2,
            2,
            PoolLifecycleConfig {
                min_idle: 0,
                idle_ttl_ms: Some(100),
                max_lifetime_ms: Some(500),
            },
            |_| next.fetch_add(1, Ordering::SeqCst) + 1,
        );

        let p1 = pool.try_acquire_at("db-a", 0).expect("ok").expect("p1");
        assert_eq!(*p1, 1);
        p1.release_at(10);

        // Reuse within idle_ttl_ms.
        let p1_again = pool.try_acquire_at("db-a", 50).expect("ok").expect("reuse");
        assert_eq!(*p1_again, 1);
        p1_again.release_at(60);

        // Evict after idle_ttl_ms elapses -> empty bucket pruned.
        assert_eq!(pool.evict_expired(200).expect("evict"), 1);
        assert_eq!(pool.tracked_keys().expect("keys"), 0, "empty bucket pruned");

        // Discard also prunes empty bucket and records stat.
        let p2 = pool.try_acquire_at("db-b", 210).expect("ok").expect("p2");
        p2.discard();
        assert_eq!(pool.tracked_keys().expect("keys"), 0);
        let stats = pool.stats().expect("stats");
        assert_eq!(stats.hits, 1);
        assert_eq!(stats.misses, 2);
        assert_eq!(stats.idle_evictions, 1);
        assert_eq!(stats.discarded, 1);
    }
}
