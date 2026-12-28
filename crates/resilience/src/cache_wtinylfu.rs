//! Weighted, TTL/TTI-aware bounded cache with LRU and Window-TinyLFU admission (`no_std` + `alloc`).

use alloc::vec::Vec;
use core::hash::Hash;

use crate::cache_index::{MixHasher, TaggedIndex};
use crate::cache_lru::CacheStats;
use crate::cache_sketch::FrequencySketch;

const NONE_IDX: u32 = u32::MAX;

/// Admission and eviction strategy for [`BoundedCache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum EvictionPolicy {
    /// Strict recency-only LRU.
    Lru,
    /// Scan-resistant Window-TinyLFU (1% window + 20/80 SLRU gated by 4-bit frequency sketch).
    #[default]
    WindowTinyLfu,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Segment {
    Window,
    Probation,
    Protected,
}

/// Configuration for [`BoundedCache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundedCacheConfig {
    /// Maximum number of entries (`0` disables caching).
    pub entry_cap: usize,
    /// Optional aggregate weight cap (`None` = entry-count only).
    pub weight_cap: Option<u64>,
    /// Optional time-to-live from insertion/update in milliseconds.
    pub expire_after_write_ms: Option<u64>,
    /// Optional time-to-idle from last access in milliseconds.
    pub expire_after_access_ms: Option<u64>,
    /// Eviction/admission policy.
    pub policy: EvictionPolicy,
}

impl BoundedCacheConfig {
    /// Creates an entry-bounded Window-TinyLFU configuration.
    #[must_use]
    pub const fn new(entry_cap: usize) -> Self {
        Self {
            entry_cap,
            weight_cap: None,
            expire_after_write_ms: None,
            expire_after_access_ms: None,
            policy: EvictionPolicy::WindowTinyLfu,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct SegList {
    head: u32,
    tail: u32,
    len: usize,
}

impl SegList {
    const EMPTY: Self = Self {
        head: NONE_IDX,
        tail: NONE_IDX,
        len: 0,
    };
}

#[derive(Debug, Clone)]
struct Entry<K, V> {
    prev: u32,
    next: u32,
    seg: Segment,
    hash: u64,
    weight: u64,
    inserted_at_ms: u64,
    accessed_at_ms: u64,
    key: K,
    value: V,
}

/// Bounded `#![no_std]+alloc` cache supporting Window-TinyLFU, `weight_cap`, TTL, and TTI.
#[derive(Debug, Clone)]
pub struct BoundedCache<K, V> {
    config: BoundedCacheConfig,
    seed: u64,
    entries: Vec<Entry<K, V>>,
    index: TaggedIndex,
    window: SegList,
    probation: SegList,
    protected: SegList,
    total_weight: u64,
    sketch: FrequencySketch,
    stats: CacheStats,
}

impl<K, V> BoundedCache<K, V>
where
    K: Eq + Hash,
{
    /// Creates a bounded cache from `config`.
    #[must_use]
    pub fn new(config: BoundedCacheConfig) -> Self {
        Self {
            config,
            seed: 0x243f_6a88_85a3_08d3,
            entries: Vec::with_capacity(config.entry_cap.min(1024)),
            index: TaggedIndex::with_capacity(config.entry_cap.min(1024)),
            window: SegList::EMPTY,
            probation: SegList::EMPTY,
            protected: SegList::EMPTY,
            total_weight: 0,
            sketch: FrequencySketch::with_capacity(config.entry_cap),
            stats: CacheStats::default(),
        }
    }

    /// Returns live entry count.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns current aggregate weight.
    #[must_use]
    pub const fn total_weight(&self) -> u64 {
        self.total_weight
    }

    /// Returns cumulative statistics.
    #[must_use]
    pub const fn stats(&self) -> CacheStats {
        self.stats
    }

    /// Looks up `key` at `now_ms`, expiring stale entries and promoting live hits.
    pub fn get(&mut self, key: &K, now_ms: u64) -> Option<&V> {
        let hash = MixHasher::hash_one(self.seed, key);
        let slot = self.index.find(hash, |s| {
            usize::try_from(s).is_ok_and(|i| self.entries[i].key == *key)
        });
        let Some(slot) = slot else {
            self.stats.misses = self.stats.misses.saturating_add(1);
            return None;
        };
        let idx = usize::try_from(slot).ok()?;
        if self.is_expired(&self.entries[idx], now_ms) {
            let _ = self.remove_slot(slot);
            self.stats.expiry_evictions = self.stats.expiry_evictions.saturating_add(1);
            self.stats.misses = self.stats.misses.saturating_add(1);
            return None;
        }
        self.entries[idx].accessed_at_ms = now_ms;
        self.stats.hits = self.stats.hits.saturating_add(1);
        if matches!(self.config.policy, EvictionPolicy::WindowTinyLfu) {
            self.sketch.increment(hash);
        }
        self.promote_on_hit(slot);
        Some(&self.entries[idx].value)
    }

    /// Inserts or updates `(key, value)` with weight `1` at `now_ms`.
    pub fn insert(&mut self, key: K, value: V, now_ms: u64) -> Option<V> {
        self.insert_weighted(key, value, 1, now_ms)
    }

    /// Stores `(key, value)` with an explicit `weight` at timestamp `now_ms`.
    ///
    /// Rejects items whose `weight` exceeds `weight_cap` (overflow-safe).
    pub fn insert_weighted(&mut self, key: K, value: V, weight: u64, now_ms: u64) -> Option<V> {
        if self.config.entry_cap == 0 {
            return None;
        }
        if let Some(max_w) = self.config.weight_cap
            && weight > max_w
        {
            return None;
        }

        let hash = MixHasher::hash_one(self.seed, &key);
        if let Some(slot) = self.index.find(hash, |s| {
            usize::try_from(s).is_ok_and(|i| self.entries[i].key == key)
        }) {
            let idx = usize::try_from(slot).ok()?;
            let old_weight = self.entries[idx].weight;
            self.total_weight = self.total_weight.saturating_sub(old_weight);
            self.entries[idx].weight = weight;
            self.entries[idx].inserted_at_ms = now_ms;
            self.entries[idx].accessed_at_ms = now_ms;
            let prev = core::mem::replace(&mut self.entries[idx].value, value);
            if let Some(sum) = self.total_weight.checked_add(weight) {
                self.total_weight = sum;
            } else {
                // Overflow near u64::MAX: zero weight before removal so total_weight is not corrupted.
                self.entries[idx].weight = 0;
                let _ = self.remove_slot(slot);
                return Some(prev);
            }
            self.promote_on_hit(slot);
            self.enforce_limits(now_ms);
            self.stats.updates = self.stats.updates.saturating_add(1);
            return Some(prev);
        }

        // Guard against aggregate weight overflow near `u64::MAX`.
        while self.total_weight.checked_add(weight).is_none() {
            if !self.evict_one(now_ms) {
                return None;
            }
        }

        if matches!(self.config.policy, EvictionPolicy::WindowTinyLfu) {
            self.sketch.increment(hash);
        }

        let Ok(slot) = u32::try_from(self.entries.len()) else {
            return None;
        };
        let target_seg = match self.config.policy {
            EvictionPolicy::Lru => Segment::Probation,
            EvictionPolicy::WindowTinyLfu => Segment::Window,
        };
        self.entries.push(Entry {
            prev: NONE_IDX,
            next: NONE_IDX,
            seg: target_seg,
            hash,
            weight,
            inserted_at_ms: now_ms,
            accessed_at_ms: now_ms,
            key,
            value,
        });
        let entries = &self.entries;
        self.index.insert_with_rehash(hash, slot, |s| {
            usize::try_from(s).ok().map_or(0, |i| entries[i].hash)
        });
        self.push_front(target_seg, slot);
        self.total_weight = self.total_weight.saturating_add(weight);
        self.stats.inserts = self.stats.inserts.saturating_add(1);

        self.enforce_limits(now_ms);
        None
    }

    /// Removes `key` if present.
    pub fn remove(&mut self, key: &K) -> Option<V> {
        let hash = MixHasher::hash_one(self.seed, key);
        let slot = self.index.find(hash, |s| {
            usize::try_from(s).is_ok_and(|i| self.entries[i].key == *key)
        })?;
        let val = self.remove_slot(slot)?;
        self.stats.manual_removals = self.stats.manual_removals.saturating_add(1);
        Some(val)
    }

    /// Clears all entries and resets the frequency sketch.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.index.clear();
        self.window = SegList::EMPTY;
        self.probation = SegList::EMPTY;
        self.protected = SegList::EMPTY;
        self.total_weight = 0;
        self.sketch.clear();
    }

    fn is_expired(&self, entry: &Entry<K, V>, now_ms: u64) -> bool {
        if let Some(ttl) = self.config.expire_after_write_ms
            && now_ms.saturating_sub(entry.inserted_at_ms) >= ttl
        {
            return true;
        }
        if let Some(tti) = self.config.expire_after_access_ms
            && now_ms.saturating_sub(entry.accessed_at_ms) >= tti
        {
            return true;
        }
        false
    }

    fn promote_on_hit(&mut self, slot: u32) {
        let Ok(idx) = usize::try_from(slot) else {
            return;
        };
        let seg = self.entries[idx].seg;
        match (self.config.policy, seg) {
            (EvictionPolicy::Lru, _) | (EvictionPolicy::WindowTinyLfu, Segment::Window | Segment::Protected) => {
                self.unlink(slot);
                self.push_front(seg, slot);
            }
            (EvictionPolicy::WindowTinyLfu, Segment::Probation) => {
                self.unlink(slot);
                self.entries[idx].seg = Segment::Protected;
                self.push_front(Segment::Protected, slot);
                self.rebalance_protected();
            }
        }
    }

    fn rebalance_protected(&mut self) {
        let protected_cap = (self.config.entry_cap * 4) / 5;
        while self.protected.len > protected_cap.max(1) && self.protected.tail != NONE_IDX {
            let demoted = self.protected.tail;
            self.unlink(demoted);
            if let Ok(idx) = usize::try_from(demoted) {
                self.entries[idx].seg = Segment::Probation;
                self.push_front(Segment::Probation, demoted);
            }
        }
    }

    fn enforce_limits(&mut self, now_ms: u64) {
        if matches!(self.config.policy, EvictionPolicy::WindowTinyLfu) {
            let window_cap = (self.config.entry_cap / 100).max(1);
            while self.window.len > window_cap && self.window.tail != NONE_IDX {
                let candidate = self.window.tail;
                self.unlink(candidate);
                if let Ok(idx) = usize::try_from(candidate) {
                    self.entries[idx].seg = Segment::Probation;
                    self.push_front(Segment::Probation, candidate);
                }
            }
        }
        while self.over_limits() {
            if !self.evict_one(now_ms) {
                break;
            }
        }
    }

    fn over_limits(&self) -> bool {
        if self.entries.len() > self.config.entry_cap {
            return true;
        }
        if let Some(max_w) = self.config.weight_cap
            && self.total_weight > max_w
        {
            return true;
        }
        false
    }

    fn evict_one(&mut self, now_ms: u64) -> bool {
        let victim = match self.config.policy {
            EvictionPolicy::Lru => self.probation.tail,
            EvictionPolicy::WindowTinyLfu => self.select_tinylfu_victim(),
        };
        if victim == NONE_IDX {
            return false;
        }
        let expired = usize::try_from(victim)
            .is_ok_and(|i| self.is_expired(&self.entries[i], now_ms));
        let _ = self.remove_slot(victim);
        if expired {
            self.stats.expiry_evictions = self.stats.expiry_evictions.saturating_add(1);
        } else {
            self.stats.capacity_evictions = self.stats.capacity_evictions.saturating_add(1);
        }
        true
    }

    fn select_tinylfu_victim(&self) -> u32 {
        // Compare oldest candidate in Probation against oldest in Protected (or Window fallback).
        let cand = self.probation.tail;
        let main_victim = self.protected.tail;
        if cand != NONE_IDX && main_victim != NONE_IDX {
            let cand_freq = usize::try_from(cand)
                .ok()
                .map_or(0, |i| self.sketch.estimate(self.entries[i].hash));
            let main_freq = usize::try_from(main_victim)
                .ok()
                .map_or(0, |i| self.sketch.estimate(self.entries[i].hash));
            if cand_freq > main_freq {
                return main_victim;
            }
            return cand;
        }
        if cand != NONE_IDX {
            cand
        } else if main_victim != NONE_IDX {
            main_victim
        } else {
            self.window.tail
        }
    }

    fn list_mut(&mut self, seg: Segment) -> &mut SegList {
        match seg {
            Segment::Window => &mut self.window,
            Segment::Probation => &mut self.probation,
            Segment::Protected => &mut self.protected,
        }
    }

    fn push_front(&mut self, seg: Segment, slot: u32) {
        let Ok(idx) = usize::try_from(slot) else {
            return;
        };
        let old_head = self.list_mut(seg).head;
        self.entries[idx].prev = NONE_IDX;
        self.entries[idx].next = old_head;
        if old_head == NONE_IDX {
            self.list_mut(seg).tail = slot;
        } else if let Ok(h) = usize::try_from(old_head) {
            self.entries[h].prev = slot;
        }
        let list = self.list_mut(seg);
        list.head = slot;
        list.len += 1;
    }

    fn unlink(&mut self, slot: u32) {
        let Ok(idx) = usize::try_from(slot) else {
            return;
        };
        let seg = self.entries[idx].seg;
        let prev = self.entries[idx].prev;
        let next = self.entries[idx].next;
        if prev == NONE_IDX {
            self.list_mut(seg).head = next;
        } else if let Ok(p) = usize::try_from(prev) {
            self.entries[p].next = next;
        }
        if next == NONE_IDX {
            self.list_mut(seg).tail = prev;
        } else if let Ok(n) = usize::try_from(next) {
            self.entries[n].prev = prev;
        }
        let list = self.list_mut(seg);
        list.len = list.len.saturating_sub(1);
        self.entries[idx].prev = NONE_IDX;
        self.entries[idx].next = NONE_IDX;
    }

    fn remove_slot(&mut self, slot: u32) -> Option<V> {
        let idx = usize::try_from(slot).ok()?;
        let hash = self.entries[idx].hash;
        let weight = self.entries[idx].weight;
        self.unlink(slot);
        {
            let entries = &self.entries;
            let _ = self.index.erase_slot(hash, slot, |s| {
                usize::try_from(s).ok().map_or(0, |i| entries[i].hash)
            });
        }
        self.total_weight = self.total_weight.saturating_sub(weight);

        let last_idx = self.entries.len() - 1;
        let removed = self.entries.swap_remove(idx);
        if idx < last_idx {
            let moved_old = u32::try_from(last_idx).ok()?;
            let moved_new = slot;
            let moved_hash = self.entries[idx].hash;
            let moved_seg = self.entries[idx].seg;
            let moved_prev = self.entries[idx].prev;
            let moved_next = self.entries[idx].next;
            if moved_prev == NONE_IDX {
                if self.list_mut(moved_seg).head == moved_old {
                    self.list_mut(moved_seg).head = moved_new;
                }
            } else if let Ok(p) = usize::try_from(moved_prev) {
                self.entries[p].next = moved_new;
            }
            if moved_next == NONE_IDX {
                if self.list_mut(moved_seg).tail == moved_old {
                    self.list_mut(moved_seg).tail = moved_new;
                }
            } else if let Ok(n) = usize::try_from(moved_next) {
                self.entries[n].prev = moved_new;
            }
            self.index.replace_slot_index(moved_hash, moved_old, moved_new);
        }
        Some(removed.value)
    }
}
