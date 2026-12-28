//! Multi-shard concurrent GCRA limiter with 64-byte aligned shard slots (`std`).

use alloc::vec::Vec;
use std::sync::Mutex;

use crate::quota_gcra::{GcraLimiter, GcraPolicy, GcraRejection};

const MAX_SHARDS: usize = 256;

#[repr(align(64))]
#[derive(Debug)]
struct PaddedShard {
    inner: Mutex<GcraLimiter>,
}

/// Concurrent sharded keyed GCRA limiter with cache-line-isolated shards.
#[derive(Debug)]
pub struct ShardedGcra {
    shards: Vec<PaddedShard>,
    mask: usize,
}

impl ShardedGcra {
    /// Creates a sharded limiter with `shard_count` rounded up to a power of two (`1..=256`),
    /// each shard bounded to `max_entries_per_shard`.
    #[must_use]
    pub fn new(policy: GcraPolicy, shard_count: usize, max_entries_per_shard: usize) -> Self {
        let count = shard_count.clamp(1, MAX_SHARDS).next_power_of_two().min(MAX_SHARDS);
        let mut shards = Vec::with_capacity(count);
        for _ in 0..count {
            shards.push(PaddedShard {
                inner: Mutex::new(GcraLimiter::new(policy).with_max_entries(max_entries_per_shard)),
            });
        }
        Self {
            shards,
            mask: count - 1,
        }
    }

    /// Returns the number of shards.
    #[must_use]
    pub fn shard_count(&self) -> usize {
        self.shards.len()
    }

    /// Admits one unit for `key` at `now_ms`.
    ///
    /// # Errors
    ///
    /// Returns [`GcraRejection`] when non-conforming or if the shard lock is poisoned.
    pub fn try_acquire(&self, key: &str, now_ms: u64) -> Result<(), GcraRejection> {
        self.try_acquire_cost(key, now_ms, 1)
    }

    /// Admits `cost` units for `key` at `now_ms`.
    ///
    /// # Errors
    ///
    /// Returns [`GcraRejection`] when non-conforming or if the shard lock is poisoned.
    pub fn try_acquire_cost(&self, key: &str, now_ms: u64, cost: u32) -> Result<(), GcraRejection> {
        let idx = self.shard_index(key);
        let mut guard = self.shards[idx]
            .inner
            .lock()
            .map_err(|_poison| GcraRejection::new(u64::MAX))?;
        guard.try_acquire_cost(key, now_ms, cost)
    }

    /// Drops inactive entries from every shard at `now_ms` and sums evicted keys.
    pub fn retain_active(&self, now_ms: u64) -> usize {
        let mut total = 0_usize;
        for shard in &self.shards {
            if let Ok(mut guard) = shard.inner.lock() {
                total = total.saturating_add(guard.retain_active(now_ms));
            }
        }
        total
    }

    /// Counts active keys summed over every shard.
    #[must_use]
    pub fn tracked(&self) -> usize {
        let mut total = 0_usize;
        for shard in &self.shards {
            if let Ok(guard) = shard.inner.lock() {
                total = total.saturating_add(guard.tracked());
            }
        }
        total
    }

    fn shard_index(&self, key: &str) -> usize {
        let mut hash = 0xcbf2_9ce4_8422_2325_u64;
        for &byte in key.as_bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
        let mixed = hash ^ (hash >> 32);
        let mask_u64 = u64::try_from(self.mask).unwrap_or(0);
        usize::try_from(mixed & mask_u64).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::ShardedGcra;
    use crate::quota_gcra::GcraPolicy;

    #[test]
    fn sharded_gcra_enforces_per_key_quota_and_prunes_idle_entries() {
        let policy = GcraPolicy::try_from_parts(100, 2).expect("policy");
        let limiter = ShardedGcra::new(policy, 4, 16);
        assert_eq!(limiter.shard_count(), 4);
        assert!(limiter.try_acquire("k1", 0).is_ok());
        assert!(limiter.try_acquire("k1", 0).is_ok());
        assert!(limiter.try_acquire("k1", 0).is_err());
        assert!(limiter.try_acquire("k2", 0).is_ok());
        assert_eq!(limiter.tracked(), 2);
        assert_eq!(limiter.retain_active(500), 2);
        assert_eq!(limiter.tracked(), 0);
    }
}
