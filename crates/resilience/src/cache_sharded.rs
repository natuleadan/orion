//! Striped concurrent bounded cache isolating shard locks on 64-byte boundaries (`std` + `cache`).

use alloc::vec::Vec;
use core::hash::Hash;
use std::sync::Mutex;

use crate::cache_index::MixHasher;
use crate::cache_lru::CacheStats;
use crate::cache_wtinylfu::{BoundedCache, BoundedCacheConfig};

const SHARD_CAP: usize = 256;

#[repr(align(64))]
#[derive(Debug)]
struct PaddedCacheShard<K, V> {
    inner: Mutex<BoundedCache<K, V>>,
}

/// Concurrent sharded wrapper around [`BoundedCache`] with cache-line-isolated shards.
#[derive(Debug)]
pub struct ShardedBoundedCache<K, V> {
    shards: Vec<PaddedCacheShard<K, V>>,
    mask: usize,
    seed: u64,
}

impl<K, V> ShardedBoundedCache<K, V>
where
    K: Eq + Hash,
{
    /// Creates a sharded cache with `shard_count` rounded up to a power of two (`1..=256`).
    #[must_use]
    pub fn new(config: BoundedCacheConfig, shard_count: usize) -> Self {
        let count = shard_count.clamp(1, SHARD_CAP).next_power_of_two().min(SHARD_CAP);
        let per_shard_entries = config.entry_cap.div_ceil(count);
        let per_shard_weight = config.weight_cap.map(|w| {
            let count_u64 = u64::try_from(count).unwrap_or(1);
            w.div_ceil(count_u64)
        });
        let shard_cfg = BoundedCacheConfig {
            entry_cap: per_shard_entries,
            weight_cap: per_shard_weight,
            ..config
        };
        let mut shards = Vec::with_capacity(count);
        for _ in 0..count {
            shards.push(PaddedCacheShard {
                inner: Mutex::new(BoundedCache::new(shard_cfg)),
            });
        }
        Self {
            shards,
            mask: count - 1,
            seed: 0x9e37_79b9_7f4a_7c15,
        }
    }

    /// Returns the shard count.
    #[must_use]
    pub fn shard_count(&self) -> usize {
        self.shards.len()
    }

    /// Inserts or updates `(key, value)` with weight `1` at `now_ms`.
    pub fn insert(&self, key: K, value: V, now_ms: u64) -> Option<V> {
        self.insert_weighted(key, value, 1, now_ms)
    }

    /// Stores `(key, value)` with an explicit `weight` at timestamp `now_ms`.
    pub fn insert_weighted(&self, key: K, value: V, weight: u64, now_ms: u64) -> Option<V> {
        let idx = self.shard_index(&key);
        let Ok(mut guard) = self.shards[idx].inner.lock() else {
            return None;
        };
        guard.insert_weighted(key, value, weight, now_ms)
    }

    /// Looks up `key` at `now_ms`, cloning the value out of the shard lock.
    #[must_use]
    pub fn get_cloned(&self, key: &K, now_ms: u64) -> Option<V>
    where
        V: Clone,
    {
        let idx = self.shard_index(key);
        let Ok(mut guard) = self.shards[idx].inner.lock() else {
            return None;
        };
        guard.get(key, now_ms).cloned()
    }

    /// Removes `key` if present.
    pub fn remove(&self, key: &K) -> Option<V> {
        let idx = self.shard_index(key);
        let Ok(mut guard) = self.shards[idx].inner.lock() else {
            return None;
        };
        guard.remove(key)
    }

    /// Aggregates statistics across all shards.
    #[must_use]
    pub fn stats(&self) -> CacheStats {
        let mut total = CacheStats::default();
        for shard in &self.shards {
            if let Ok(guard) = shard.inner.lock() {
                let s = guard.stats();
                total.hits = total.hits.saturating_add(s.hits);
                total.misses = total.misses.saturating_add(s.misses);
                total.inserts = total.inserts.saturating_add(s.inserts);
                total.updates = total.updates.saturating_add(s.updates);
                total.capacity_evictions = total.capacity_evictions.saturating_add(s.capacity_evictions);
                total.expiry_evictions = total.expiry_evictions.saturating_add(s.expiry_evictions);
                total.manual_removals = total.manual_removals.saturating_add(s.manual_removals);
            }
        }
        total
    }

    fn shard_index(&self, key: &K) -> usize {
        let hash = MixHasher::hash_one(self.seed, key);
        let mask_u64 = u64::try_from(self.mask).unwrap_or(0);
        usize::try_from(hash & mask_u64).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::ShardedBoundedCache;
    use crate::cache_wtinylfu::{BoundedCache, BoundedCacheConfig, EvictionPolicy};

    #[test]
    fn sharded_cache_inserts_reads_and_aggregates_stats() {
        let cache = ShardedBoundedCache::<u32, u32>::new(BoundedCacheConfig::new(64), 4);
        assert_eq!(cache.shard_count(), 4);
        for k in 0..20_u32 {
            let _ = cache.insert(k, k * 10, 0);
        }
        assert_eq!(cache.get_cloned(&5, 1), Some(50));
        assert_eq!(cache.get_cloned(&999, 1), None);
        let stats = cache.stats();
        assert_eq!(stats.inserts, 20);
        assert_eq!(stats.hits, 1);
        assert_eq!(stats.misses, 1);
    }

    #[test]
    fn tinylfu_beats_lru_under_scan_pollution_and_enforces_weight_and_tti() {
        let mut lru = BoundedCache::new(BoundedCacheConfig {
            policy: EvictionPolicy::Lru,
            ..BoundedCacheConfig::new(16)
        });
        let mut tinylfu = BoundedCache::new(BoundedCacheConfig::new(16));

        for k in 0..8_u32 {
            let _ = lru.insert(k, k, 0);
            let _ = tinylfu.insert(k, k, 0);
        }
        for _ in 0..10 {
            for k in 0..8_u32 {
                let _ = lru.get(&k, 1);
                let _ = tinylfu.get(&k, 1);
            }
        }
        for cold in 100..132_u32 {
            let _ = lru.insert(cold, cold, 2);
            let _ = tinylfu.insert(cold, cold, 2);
        }
        let lru_hits = (0..8_u32).filter(|k| lru.get(k, 3).is_some()).count();
        let tinylfu_hits = (0..8_u32).filter(|k| tinylfu.get(k, 3).is_some()).count();
        assert!(tinylfu_hits > lru_hits, "TinyLFU ({tinylfu_hits}) must beat LRU ({lru_hits}) under scan");

        let mut weighted = BoundedCache::new(BoundedCacheConfig {
            entry_cap: 10,
            weight_cap: Some(100),
            expire_after_write_ms: Some(1_000),
            expire_after_access_ms: Some(100),
            policy: EvictionPolicy::WindowTinyLfu,
        });
        assert!(weighted.insert_weighted(1_u32, 1_u32, 101, 0).is_none());
        assert_eq!(weighted.len(), 0, "oversized item rejected");
        let _ = weighted.insert_weighted(1, 10, 60, 0);
        let _ = weighted.insert_weighted(2, 20, 60, 1);
        assert!(weighted.total_weight() <= 100);
        assert_eq!(weighted.get(&2, 50), Some(&20));
        assert_eq!(weighted.get(&2, 200), None, "TTI expires idle entry");
    }
}
