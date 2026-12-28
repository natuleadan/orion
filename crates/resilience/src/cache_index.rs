//! Flat open-addressed slot table using backward-shift erasure (`#![no_std]` + `alloc`).
//!
//! Avoids tombstones by shifting displaced entries toward their home bucket on delete.

use alloc::vec;
use alloc::vec::Vec;
use core::hash::{Hash, Hasher};

const EMPTY_CELL: u64 = 0;

/// Deterministic 64-bit mixer used by the open-addressed cache index (`no_std`).
#[derive(Debug, Clone, Copy)]
pub(crate) struct MixHasher {
    state: u64,
}

impl MixHasher {
    pub(crate) const fn new(seed: u64) -> Self {
        Self {
            state: seed ^ 0x9E37_79B9_7F4A_7C15,
        }
    }

    pub(crate) fn hash_one<K: Hash + ?Sized>(seed: u64, key: &K) -> u64 {
        let mut h = Self::new(seed);
        key.hash(&mut h);
        let mut x = h.finish();
        x ^= x >> 33;
        x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
        x ^= x >> 33;
        x = x.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
        x ^ (x >> 33)
    }
}

impl Hasher for MixHasher {
    fn finish(&self) -> u64 {
        self.state
    }

    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.state ^= u64::from(byte);
            self.state = self.state.wrapping_mul(0x0100_0000_01b3);
        }
    }
}

/// Flat probe table mapping 64-bit hashes to `u32` arena indices.
///
/// Each occupied cell packs `(hash_tag_32 << 32) | (slot_u32 + 1)`.
#[derive(Debug, Clone)]
pub(crate) struct TaggedIndex {
    cells: Vec<u64>,
    mask: usize,
    count: usize,
}

impl TaggedIndex {
    pub(crate) fn with_capacity(expected: usize) -> Self {
        let cap = expected
            .saturating_mul(2)
            .max(8)
            .checked_next_power_of_two()
            .unwrap_or(1_usize << (usize::BITS - 1));
        Self {
            cells: vec![EMPTY_CELL; cap],
            mask: cap - 1,
            count: 0,
        }
    }

    pub(crate) fn clear(&mut self) {
        self.cells.fill(EMPTY_CELL);
        self.count = 0;
    }

    pub(crate) fn find<F>(&self, hash: u64, mut matches_slot: F) -> Option<u32>
    where
        F: FnMut(u32) -> bool,
    {
        let tag = hash_tag(hash);
        let mut pos = bucket_pos(hash, self.mask);
        loop {
            let cell = self.cells[pos];
            if cell == EMPTY_CELL {
                return None;
            }
            if cell_tag(cell) == tag {
                let slot = cell_slot(cell);
                if matches_slot(slot) {
                    return Some(slot);
                }
            }
            pos = (pos + 1) & self.mask;
        }
    }

    pub(crate) fn insert_with_rehash<F>(&mut self, hash: u64, slot: u32, slot_hash: F)
    where
        F: Fn(u32) -> u64,
    {
        if (self.count + 1) * 4 >= self.cells.len() * 3 {
            let new_cap = self.cells.len().saturating_mul(2).max(8);
            self.rehash(new_cap, slot_hash);
        }
        self.insert_raw(hash, slot);
    }

    /// Deletes `target_slot` by shifting subsequent probe-chain occupants backward.
    pub(crate) fn erase_slot<F>(&mut self, hash: u64, target_slot: u32, slot_hash: F) -> bool
    where
        F: Fn(u32) -> u64,
    {
        let tag = hash_tag(hash);
        let mut hole = bucket_pos(hash, self.mask);
        loop {
            let cell = self.cells[hole];
            if cell == EMPTY_CELL {
                return false;
            }
            if cell_tag(cell) == tag && cell_slot(cell) == target_slot {
                break;
            }
            hole = (hole + 1) & self.mask;
        }

        // Backward-shift subsequent displaced entries into the vacated hole.
        let mut cur = (hole + 1) & self.mask;
        loop {
            let cell = self.cells[cur];
            if cell == EMPTY_CELL {
                self.cells[hole] = EMPTY_CELL;
                self.count = self.count.saturating_sub(1);
                return true;
            }
            let ideal = bucket_pos(slot_hash(cell_slot(cell)), self.mask);
            let dist_cur = cur.wrapping_sub(ideal) & self.mask;
            let dist_hole = hole.wrapping_sub(ideal) & self.mask;
            if dist_hole < dist_cur {
                self.cells[hole] = cell;
                hole = cur;
            }
            cur = (cur + 1) & self.mask;
        }
    }

    /// Updates a moved slot's index in place (used after dense swap-remove).
    pub(crate) fn replace_slot_index(&mut self, hash: u64, old_slot: u32, new_slot: u32) {
        let tag = hash_tag(hash);
        let mut pos = bucket_pos(hash, self.mask);
        loop {
            let cell = self.cells[pos];
            if cell == EMPTY_CELL {
                return;
            }
            if cell_tag(cell) == tag && cell_slot(cell) == old_slot {
                self.cells[pos] = pack_cell(tag, new_slot);
                return;
            }
            pos = (pos + 1) & self.mask;
        }
    }

    fn insert_raw(&mut self, hash: u64, slot: u32) {
        let packed = pack_cell(hash_tag(hash), slot);
        let mut pos = bucket_pos(hash, self.mask);
        while self.cells[pos] != EMPTY_CELL {
            pos = (pos + 1) & self.mask;
        }
        self.cells[pos] = packed;
        self.count += 1;
    }

    fn rehash<F>(&mut self, new_cap: usize, slot_hash: F)
    where
        F: Fn(u32) -> u64,
    {
        let old = core::mem::replace(&mut self.cells, vec![EMPTY_CELL; new_cap]);
        self.mask = new_cap - 1;
        self.count = 0;
        for cell in old {
            if cell != EMPTY_CELL {
                let slot = cell_slot(cell);
                let h = slot_hash(slot);
                self.insert_raw(h, slot);
            }
        }
    }
}

const fn hash_tag(hash: u64) -> u32 {
    let [_, _, _, _, b4, b5, b6, b7] = hash.to_le_bytes();
    let raw = u32::from_le_bytes([b4, b5, b6, b7]);
    if raw == 0 { 1 } else { raw }
}

const fn pack_cell(tag: u32, slot: u32) -> u64 {
    let [s0, s1, s2, s3] = slot.wrapping_add(1).to_le_bytes();
    let [t0, t1, t2, t3] = tag.to_le_bytes();
    u64::from_le_bytes([s0, s1, s2, s3, t0, t1, t2, t3])
}

const fn cell_tag(cell: u64) -> u32 {
    let [_, _, _, _, t0, t1, t2, t3] = cell.to_le_bytes();
    u32::from_le_bytes([t0, t1, t2, t3])
}

const fn cell_slot(cell: u64) -> u32 {
    let [s0, s1, s2, s3, ..] = cell.to_le_bytes();
    u32::from_le_bytes([s0, s1, s2, s3]).wrapping_sub(1)
}

fn bucket_pos(hash: u64, mask: usize) -> usize {
    let mask_u64 = u64::try_from(mask).unwrap_or(0);
    usize::try_from(hash & mask_u64).unwrap_or(0)
}
