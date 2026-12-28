//! Dense-arena `O(1)` LRU cache without tombstones (`no_std` + `alloc`).

use alloc::vec::Vec;
use core::hash::Hash;

use crate::cache_index::{MixHasher, TaggedIndex};

const NONE_IDX: u32 = u32::MAX;

/// Aggregated lookup and eviction metrics for Orion bounded caches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CacheStats {
    /// Successful lookups.
    pub hits: u64,
    /// Missed lookups (absent or expired).
    pub misses: u64,
    /// Fresh key insertions.
    pub inserts: u64,
    /// In-place updates to existing keys.
    pub updates: u64,
    /// Entries evicted due to entry or weight capacity.
    pub capacity_evictions: u64,
    /// Entries evicted due to TTL/TTI expiration.
    pub expiry_evictions: u64,
    /// Entries explicitly removed by caller.
    pub manual_removals: u64,
}

#[derive(Debug, Clone, Copy)]
enum EvictAccounting {
    Capacity,
    Manual,
}

#[derive(Debug, Clone)]
struct LruNode<K, V> {
    prev: u32,
    next: u32,
    hash: u64,
    key: K,
    value: V,
}

/// Exact `O(1)` bounded LRU cache backed by a dense `Vec` arena and Knuth Algorithm R index.
#[derive(Debug, Clone)]
pub struct BoundedLru<K, V> {
    capacity: usize,
    seed: u64,
    nodes: Vec<LruNode<K, V>>,
    index: TaggedIndex,
    head: u32,
    tail: u32,
    stats: CacheStats,
}

impl<K, V> BoundedLru<K, V>
where
    K: Eq + Hash,
{
    /// Initializes a cache bounded to `capacity` slots (`0` disables retention).
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self::with_capacity_and_seed(capacity, 0x517c_c1b7_2722_0a95)
    }

    /// Creates a bounded LRU cache with an explicit hash seed for deterministic mixing.
    #[must_use]
    pub fn with_capacity_and_seed(capacity: usize, seed: u64) -> Self {
        Self {
            capacity,
            seed,
            nodes: Vec::with_capacity(capacity),
            index: TaggedIndex::with_capacity(capacity),
            head: NONE_IDX,
            tail: NONE_IDX,
            stats: CacheStats::default(),
        }
    }

    /// Returns the number of stored entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Returns `true` when empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Returns the configured maximum entry capacity.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Returns a snapshot of cache counters.
    #[must_use]
    pub const fn stats(&self) -> CacheStats {
        self.stats
    }

    /// Looks up `key`, promoting it to most-recently-used on hit.
    pub fn get(&mut self, key: &K) -> Option<&V> {
        let hash = MixHasher::hash_one(self.seed, key);
        let slot = self.index.find(hash, |s| {
            usize::try_from(s).is_ok_and(|idx| self.nodes[idx].key == *key)
        });
        let Some(slot) = slot else {
            self.stats.misses = self.stats.misses.saturating_add(1);
            return None;
        };
        self.stats.hits = self.stats.hits.saturating_add(1);
        self.move_to_front(slot);
        let idx = usize::try_from(slot).ok()?;
        Some(&self.nodes[idx].value)
    }

    /// Reads `key` without updating LRU recency or hit/miss counters.
    #[must_use]
    pub fn peek(&self, key: &K) -> Option<&V> {
        let hash = MixHasher::hash_one(self.seed, key);
        let slot = self.index.find(hash, |s| {
            usize::try_from(s).is_ok_and(|idx| self.nodes[idx].key == *key)
        })?;
        let idx = usize::try_from(slot).ok()?;
        Some(&self.nodes[idx].value)
    }

    /// Stores `(key, value)` as most recent, displacing the oldest entry when at capacity.
    ///
    /// Returns the previous value if `key` was already present.
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        if self.capacity == 0 {
            return None;
        }
        let hash = MixHasher::hash_one(self.seed, &key);
        if let Some(slot) = self.index.find(hash, |s| {
            usize::try_from(s).is_ok_and(|idx| self.nodes[idx].key == key)
        }) {
            let idx = usize::try_from(slot).ok()?;
            let prev = core::mem::replace(&mut self.nodes[idx].value, value);
            self.move_to_front(slot);
            self.stats.updates = self.stats.updates.saturating_add(1);
            return Some(prev);
        }

        if self.nodes.len() >= self.capacity {
            let _ = self.pop_oldest_internal(EvictAccounting::Capacity);
        }

        let Ok(slot) = u32::try_from(self.nodes.len()) else {
            return None;
        };
        self.nodes.push(LruNode {
            prev: NONE_IDX,
            next: NONE_IDX,
            hash,
            key,
            value,
        });
        let nodes = &self.nodes;
        self.index.insert_with_rehash(hash, slot, |s| {
            usize::try_from(s).ok().map_or(0, |i| nodes[i].hash)
        });
        self.push_front(slot);
        self.stats.inserts = self.stats.inserts.saturating_add(1);
        None
    }

    /// Removes `key` if present, returning its value.
    pub fn remove(&mut self, key: &K) -> Option<V> {
        let hash = MixHasher::hash_one(self.seed, key);
        let slot = self.index.find(hash, |s| {
            usize::try_from(s).is_ok_and(|idx| self.nodes[idx].key == *key)
        })?;
        let (_k, val) = self.remove_slot(slot)?;
        self.stats.manual_removals = self.stats.manual_removals.saturating_add(1);
        Some(val)
    }

    /// Removes and returns the oldest `(key, value)` entry from the cache.
    pub fn pop_oldest(&mut self) -> Option<(K, V)> {
        self.pop_oldest_internal(EvictAccounting::Manual)
    }

    /// Drops all entries while keeping allocated buffers.
    pub fn clear(&mut self) {
        self.nodes.clear();
        self.index.clear();
        self.head = NONE_IDX;
        self.tail = NONE_IDX;
    }

    fn pop_oldest_internal(&mut self, accounting: EvictAccounting) -> Option<(K, V)> {
        if self.tail == NONE_IDX {
            return None;
        }
        let victim = self.tail;
        let pair = self.remove_slot(victim)?;
        if matches!(accounting, EvictAccounting::Capacity) {
            self.stats.capacity_evictions = self.stats.capacity_evictions.saturating_add(1);
        }
        Some(pair)
    }

    fn remove_slot(&mut self, slot: u32) -> Option<(K, V)> {
        let idx = usize::try_from(slot).ok()?;
        let hash = self.nodes[idx].hash;
        self.unlink(slot);
        {
            let nodes = &self.nodes;
            let _ = self.index.erase_slot(hash, slot, |s| {
                usize::try_from(s).ok().map_or(0, |i| nodes[i].hash)
            });
        }

        let last_idx = self.nodes.len() - 1;
        let removed = self.nodes.swap_remove(idx);
        if idx < last_idx {
            // Fix intrusive links and index entry for the node moved from `last_idx` into `idx`.
            let moved_old = u32::try_from(last_idx).ok()?;
            let moved_new = slot;
            let moved_hash = self.nodes[idx].hash;
            let moved_prev = self.nodes[idx].prev;
            let moved_next = self.nodes[idx].next;
            if moved_prev == NONE_IDX {
                if self.head == moved_old {
                    self.head = moved_new;
                }
            } else if let Ok(p) = usize::try_from(moved_prev) {
                self.nodes[p].next = moved_new;
            }
            if moved_next == NONE_IDX {
                if self.tail == moved_old {
                    self.tail = moved_new;
                }
            } else if let Ok(n) = usize::try_from(moved_next) {
                self.nodes[n].prev = moved_new;
            }
            self.index.replace_slot_index(moved_hash, moved_old, moved_new);
        }
        Some((removed.key, removed.value))
    }

    fn push_front(&mut self, slot: u32) {
        let Ok(idx) = usize::try_from(slot) else {
            return;
        };
        self.nodes[idx].prev = NONE_IDX;
        self.nodes[idx].next = self.head;
        if self.head == NONE_IDX {
            self.tail = slot;
        } else if let Ok(h) = usize::try_from(self.head) {
            self.nodes[h].prev = slot;
        }
        self.head = slot;
    }

    fn unlink(&mut self, slot: u32) {
        let Ok(idx) = usize::try_from(slot) else {
            return;
        };
        let prev = self.nodes[idx].prev;
        let next = self.nodes[idx].next;
        if prev == NONE_IDX {
            self.head = next;
        } else if let Ok(p) = usize::try_from(prev) {
            self.nodes[p].next = next;
        }
        if next == NONE_IDX {
            self.tail = prev;
        } else if let Ok(n) = usize::try_from(next) {
            self.nodes[n].prev = prev;
        }
        self.nodes[idx].prev = NONE_IDX;
        self.nodes[idx].next = NONE_IDX;
    }

    fn move_to_front(&mut self, slot: u32) {
        if self.head == slot {
            return;
        }
        self.unlink(slot);
        self.push_front(slot);
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;
    use super::BoundedLru;

    #[test]
    fn dense_lru_matches_reference_oracle_across_inserts_gets_and_removes() {
        let cap = 5;
        let mut lru = BoundedLru::<u32, u32>::with_capacity(cap);
        let mut oracle: Vec<(u32, u32)> = Vec::new();

        let mut state = 0x1234_5678_9abc_def0_u64;
        for step in 0..400_u32 {
            state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            let key = u32::try_from((state >> 32) % 10).unwrap_or(0);
            let op = (state >> 48) % 3;
            match op {
                0 => {
                    let val = step;
                    let prev_lru = lru.insert(key, val);
                    let prev_ref = if let Some(pos) = oracle.iter().position(|(k, _)| *k == key) {
                        let old = oracle.remove(pos).1;
                        oracle.insert(0, (key, val));
                        Some(old)
                    } else {
                        if oracle.len() == cap {
                            let _ = oracle.pop();
                        }
                        oracle.insert(0, (key, val));
                        None
                    };
                    assert_eq!(prev_lru, prev_ref, "insert mismatch at step {step}");
                }
                1 => {
                    let got_lru = lru.get(&key).copied();
                    let got_ref = if let Some(pos) = oracle.iter().position(|(k, _)| *k == key) {
                        let item = oracle.remove(pos);
                        oracle.insert(0, item);
                        Some(item.1)
                    } else {
                        None
                    };
                    assert_eq!(got_lru, got_ref, "get mismatch at step {step}");
                }
                _ => {
                    let rem_lru = lru.remove(&key);
                    let rem_ref = oracle
                        .iter()
                        .position(|(k, _)| *k == key)
                        .map(|pos| oracle.remove(pos).1);
                    assert_eq!(rem_lru, rem_ref, "remove mismatch at step {step}");
                }
            }
            assert_eq!(lru.len(), oracle.len(), "len mismatch at step {step}");
            for &(k, v) in &oracle {
                assert_eq!(lru.peek(&k), Some(&v), "peek mismatch for key {k}");
            }
        }
    }
}
