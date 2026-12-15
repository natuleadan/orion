//! Consistent hashing ring with weighted virtual nodes (pure, `no_std`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// Ring hash: splitmix64-style avalanche over 8-byte lanes. Lane
/// mixing plus a finalizer spreads short keys (node names share long
/// prefixes) across the ring instead of clustering them.
fn ring_hash(bytes: &[u8]) -> u64 {
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    for lane in bytes.chunks(8) {
        let mut buf = [0u8; 8];
        buf[..lane.len()].copy_from_slice(lane);
        state ^= u64::from_le_bytes(buf);
        state = state.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        state ^= state >> 27;
    }
    state ^= u64::try_from(bytes.len()).unwrap_or(u64::MAX).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    state ^= state >> 31;
    state = state.wrapping_mul(0x2545_f491_4f6c_dd1d);
    state ^= state >> 29;
    state
}

/// Stable sharding ring: keys map to the first virtual node at or after their hash.
#[derive(Debug, Clone, Default)]
pub struct ConsistentHash {
    ring: Vec<(u64, String)>,
    weights: Vec<(String, u32)>,
    replicas: usize,
}

impl ConsistentHash {
    /// Creates an empty ring with `replicas` virtual points per weight unit
    /// (clamped to `1..=8192` so extreme inputs cannot exhaust memory).
    #[must_use]
    pub fn new(replicas: usize) -> Self {
        Self {
            ring: Vec::new(),
            weights: Vec::new(),
            replicas: replicas.clamp(1, 8192),
        }
    }

    /// Adds `node` with `weight` (clamped to `1..=64`); adding an existing node updates its weight.
    pub fn add(&mut self, node: impl Into<String>, weight: u32) {
        let node = node.into();
        let weight = weight.clamp(1, 64);
        if let Some(existing) = self.weights.iter_mut().find(|(name, _)| *name == node) {
            existing.1 = weight;
        } else {
            self.weights.push((node, weight));
        }
        self.rebuild();
    }

    /// Removes `node`; returns `true` when it was present.
    pub fn remove(&mut self, node: &str) -> bool {
        let before = self.weights.len();
        self.weights.retain(|(name, _)| name != node);
        let removed = self.weights.len() != before;
        if removed {
            self.rebuild();
        }
        removed
    }

    /// Returns the node owning `key`, or `None` on an empty ring.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&str> {
        if self.ring.is_empty() {
            return None;
        }
        let hash = ring_hash(key.as_bytes());
        let idx = self.ring.partition_point(|(point, _)| *point < hash);
        let wrapped = idx % self.ring.len();
        self.ring.get(wrapped).map(|(_, node)| node.as_str())
    }

    /// Returns how many distinct nodes the ring holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.weights.len()
    }

    /// Returns `true` when the ring holds no nodes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.weights.is_empty()
    }

    fn rebuild(&mut self) {
        self.ring.clear();
        for (node, weight) in &self.weights {
            let points = usize::try_from(*weight).unwrap_or(1).saturating_mul(self.replicas);
            for i in 0..points {
                let seed = format!("{node}#{i}");
                self.ring.push((ring_hash(seed.as_bytes()), node.clone()));
            }
        }
        self.ring.sort_by_key(|(point, _)| *point);
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::ConsistentHash;

    #[test]
    fn empty_ring_and_deterministic_mapping() {
        // (format! exercised through ring keys below)
        let mut ring = ConsistentHash::new(50);
        assert!(ring.is_empty());
        assert!(ring.get("anything").is_none());
        ring.add("node-a", 1);
        ring.add("node-b", 1);
        let first = alloc::string::String::from(ring.get("user-42").expect("mapped"));
        for _ in 0..10 {
            assert_eq!(ring.get("user-42").expect("mapped"), first.as_str(), "mapping is stable");
        }
    }

    #[test]
    fn removal_wraps_and_weight_skews_distribution() {
        let mut ring = ConsistentHash::new(100);
        ring.add("light", 1);
        ring.add("heavy", 10);
        let mut heavy = 0;
        let mut light = 0;
        for i in 0..2000 {
            match ring.get(&format!("key-{i}")).expect("mapped") {
                "heavy" => heavy += 1,
                _ => light += 1,
            }
        }
        assert!(heavy > light * 3, "weighted node should own most keys: heavy={heavy} light={light}");
        assert!(ring.remove("heavy"));
        assert!(!ring.remove("heavy"));
        assert_eq!(ring.get("key-1").expect("mapped"), "light");
        assert_eq!(ring.len(), 1);
    }
}
