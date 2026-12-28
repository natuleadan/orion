//! Dense generational `SlotMap<T>` with ABA-safe `u64` handles (`no_std` + `alloc`).
//!
//! Each occupied slot carries an odd 32-bit generation; freeing increments the
//! generation to an even value, and saturating wrap-around to `0` permanently
//! retires the slot instead of reusing a previously issued generation.

use alloc::vec::Vec;
use core::fmt;
use core::hash::{Hash, Hasher};
use core::marker::PhantomData;

use crate::error::{DomainError, ErrorKind};

const FREE_NONE: u32 = u32::MAX;

/// Generational handle to a value stored in a [`SlotMap`].
pub struct SlotKey<T> {
    slot: u32,
    generation: u32,
    _marker: PhantomData<fn() -> T>,
}

impl<T> SlotKey<T> {
    /// Packs `(generation, slot)` into a non-zero 64-bit token.
    #[must_use]
    pub const fn to_u64(self) -> u64 {
        let [s0, s1, s2, s3] = self.slot.to_le_bytes();
        let [g0, g1, g2, g3] = self.generation.to_le_bytes();
        u64::from_le_bytes([s0, s1, s2, s3, g0, g1, g2, g3])
    }

    /// Reconstructs a [`SlotKey`] from a packed 64-bit token.
    ///
    /// Returns `None` if the generation is even/zero or the slot index is reserved (`u32::MAX`).
    #[must_use]
    pub const fn from_u64(raw: u64) -> Option<Self> {
        let [b0, b1, b2, b3, b4, b5, b6, b7] = raw.to_le_bytes();
        let slot = u32::from_le_bytes([b0, b1, b2, b3]);
        let generation = u32::from_le_bytes([b4, b5, b6, b7]);
        if (generation & 1) == 0 || slot == FREE_NONE {
            return None;
        }
        Some(Self {
            slot,
            generation,
            _marker: PhantomData,
        })
    }

    /// Returns the slot index.
    #[must_use]
    pub const fn slot_index(self) -> u32 {
        self.slot
    }

    /// Returns the odd generation counter of this handle.
    #[must_use]
    pub const fn generation(self) -> u32 {
        self.generation
    }
}

impl<T> Copy for SlotKey<T> {}

impl<T> Clone for SlotKey<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> PartialEq for SlotKey<T> {
    fn eq(&self, other: &Self) -> bool {
        self.slot == other.slot && self.generation == other.generation
    }
}

impl<T> Eq for SlotKey<T> {}

impl<T> Hash for SlotKey<T> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.slot.hash(state);
        self.generation.hash(state);
    }
}

impl<T> fmt::Debug for SlotKey<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlotKey")
            .field("slot", &self.slot)
            .field("generation", &self.generation)
            .finish()
    }
}

#[derive(Debug, Clone, Copy)]
struct SlotEntry {
    /// Odd when occupied, even when free, `0` when permanently retired.
    generation: u32,
    /// Dense index when occupied, or next free slot (`FREE_NONE` at tail) when free.
    dense_or_next: u32,
}

/// Dense generational arena storing values contiguously in flat vectors.
#[derive(Debug, Clone)]
pub struct SlotMap<T> {
    slots: Vec<SlotEntry>,
    free_head: u32,
    values: Vec<T>,
    dense_to_slot: Vec<u32>,
}

impl<T> Default for SlotMap<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> SlotMap<T> {
    /// Creates an empty [`SlotMap`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: Vec::new(),
            free_head: FREE_NONE,
            values: Vec::new(),
            dense_to_slot: Vec::new(),
        }
    }

    /// Creates an empty [`SlotMap`] with pre-allocated capacity.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            slots: Vec::with_capacity(capacity),
            free_head: FREE_NONE,
            values: Vec::with_capacity(capacity),
            dense_to_slot: Vec::with_capacity(capacity),
        }
    }

    /// Returns the number of live entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.values.len()
    }

    /// Returns `true` when no live entries are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// Inserts `value` and returns its generational [`SlotKey`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Internal`] if the arena reaches `u32::MAX - 1` slots.
    pub fn insert(&mut self, value: T) -> Result<SlotKey<T>, DomainError> {
        let dense_idx = u32::try_from(self.values.len()).map_err(|_e| slot_capacity_err())?;
        if dense_idx == FREE_NONE {
            return Err(slot_capacity_err());
        }

        let (slot_idx, generation) = if self.free_head == FREE_NONE {
            let slot_idx = u32::try_from(self.slots.len()).map_err(|_e| slot_capacity_err())?;
            if slot_idx == FREE_NONE {
                return Err(slot_capacity_err());
            }
            self.slots.push(SlotEntry {
                generation: 1,
                dense_or_next: dense_idx,
            });
            (slot_idx, 1)
        } else {
            let slot_idx = self.free_head;
            let idx = usize::try_from(slot_idx).map_err(|_e| slot_capacity_err())?;
            let entry = &mut self.slots[idx];
            self.free_head = entry.dense_or_next;
            let next_gen = entry.generation.wrapping_add(1);
            entry.generation = next_gen;
            entry.dense_or_next = dense_idx;
            (slot_idx, next_gen)
        };

        self.values.push(value);
        self.dense_to_slot.push(slot_idx);
        Ok(SlotKey {
            slot: slot_idx,
            generation,
            _marker: PhantomData,
        })
    }

    /// Returns `true` if `key` currently points to a live entry.
    #[must_use]
    pub fn contains(&self, key: SlotKey<T>) -> bool {
        self.dense_index(key).is_some()
    }

    /// Borrows the value for `key` if still live.
    #[must_use]
    pub fn get(&self, key: SlotKey<T>) -> Option<&T> {
        let dense = self.dense_index(key)?;
        self.values.get(dense)
    }

    /// Mutably borrows the value for `key` if still live.
    #[must_use]
    pub fn get_mut(&mut self, key: SlotKey<T>) -> Option<&mut T> {
        let dense = self.dense_index(key)?;
        self.values.get_mut(dense)
    }

    /// Removes and returns the value for `key` in `O(1)` time, invalidating `key`.
    pub fn remove(&mut self, key: SlotKey<T>) -> Option<T> {
        let dense = self.dense_index(key)?;
        let slot_idx = usize::try_from(key.slot).ok()?;
        let next_gen = self.slots[slot_idx].generation.wrapping_add(1);
        self.slots[slot_idx].generation = next_gen;
        if next_gen != 0 {
            self.slots[slot_idx].dense_or_next = self.free_head;
            self.free_head = key.slot;
        } else {
            // Generation wrapped to 0: permanently retire the slot to preserve ABA safety.
            self.slots[slot_idx].dense_or_next = FREE_NONE;
        }

        let removed = self.values.swap_remove(dense);
        let _ = self.dense_to_slot.swap_remove(dense);
        if dense < self.dense_to_slot.len() {
            let moved_slot = usize::try_from(self.dense_to_slot[dense]).ok()?;
            if let Ok(new_dense) = u32::try_from(dense) {
                self.slots[moved_slot].dense_or_next = new_dense;
            }
        }
        Some(removed)
    }

    /// Retains only entries for which `predicate` returns `true`.
    pub fn retain<F>(&mut self, mut predicate: F)
    where
        F: FnMut(SlotKey<T>, &mut T) -> bool,
    {
        let mut idx = 0;
        while idx < self.values.len() {
            let slot = self.dense_to_slot[idx];
            let Some(slot_idx) = usize::try_from(slot).ok() else {
                break;
            };
            let key = SlotKey {
                slot,
                generation: self.slots[slot_idx].generation,
                _marker: PhantomData,
            };
            if predicate(key, &mut self.values[idx]) {
                idx += 1;
            } else {
                let _ = self.remove(key);
            }
        }
    }

    /// Removes all live entries, advancing generations so all existing keys become stale.
    pub fn clear(&mut self) {
        while let Some(&slot) = self.dense_to_slot.last() {
            let Some(slot_idx) = usize::try_from(slot).ok() else {
                break;
            };
            let key = SlotKey {
                slot,
                generation: self.slots[slot_idx].generation,
                _marker: PhantomData,
            };
            let _ = self.remove(key);
        }
    }

    /// Returns a contiguous slice of all live values.
    #[must_use]
    pub fn values(&self) -> &[T] {
        &self.values
    }

    /// Returns a mutable contiguous slice of all live values.
    #[must_use]
    pub fn values_mut(&mut self) -> &mut [T] {
        &mut self.values
    }

    /// Consumes the map and returns the dense vector of live values.
    #[must_use]
    pub fn into_values(self) -> Vec<T> {
        self.values
    }

    /// Iterates over `(SlotKey<T>, &T)` pairs in dense storage order.
    pub fn iter(&self) -> impl Iterator<Item = (SlotKey<T>, &T)> {
        self.dense_to_slot.iter().zip(self.values.iter()).filter_map(|(&slot, val)| {
            let slot_idx = usize::try_from(slot).ok()?;
            let key = SlotKey {
                slot,
                generation: self.slots[slot_idx].generation,
                _marker: PhantomData,
            };
            Some((key, val))
        })
    }

    fn dense_index(&self, key: SlotKey<T>) -> Option<usize> {
        let slot_idx = usize::try_from(key.slot).ok()?;
        let entry = self.slots.get(slot_idx)?;
        if entry.generation != key.generation || (entry.generation & 1) == 0 {
            return None;
        }
        usize::try_from(entry.dense_or_next).ok()
    }
}

const fn slot_capacity_err() -> DomainError {
    DomainError::new(
        ErrorKind::Internal,
        "SLOT_MAP_CAPACITY_EXCEEDED",
        "slot map capacity exceeded",
    )
}

#[cfg(test)]
mod tests {
    use super::{SlotKey, SlotMap};

    #[test]
    fn detects_aba_after_slot_reuse_and_preserves_dense_swap_remove() {
        let mut map = SlotMap::new();
        let k1 = map.insert("alpha").expect("insert alpha");
        let k2 = map.insert("beta").expect("insert beta");
        let k3 = map.insert("gamma").expect("insert gamma");
        assert_eq!(map.len(), 3);

        assert_eq!(map.remove(k1), Some("alpha"));
        assert!(!map.contains(k1));
        assert_eq!(map.get(k1), None);
        assert_eq!(map.get(k2), Some(&"beta"));
        assert_eq!(map.get(k3), Some(&"gamma"));

        let k4 = map.insert("delta").expect("reuse slot 0");
        assert_eq!(k4.slot_index(), k1.slot_index(), "slot should be reused");
        assert_ne!(k4.generation(), k1.generation(), "generation must advance");
        assert_eq!(map.get(k1), None, "stale key must never alias reused slot");
        assert_eq!(map.get(k4), Some(&"delta"));

        let packed = k4.to_u64();
        assert_eq!(SlotKey::<&str>::from_u64(packed), Some(k4));
        assert_eq!(SlotKey::<&str>::from_u64(0), None);
        assert_eq!(SlotKey::<&str>::from_u64(2_u64 << 32), None, "even generation rejected");
    }

    #[test]
    fn retain_and_clear_invalidate_removed_keys() {
        let mut map = SlotMap::with_capacity(4);
        let a = map.insert(10_u32).expect("a");
        let b = map.insert(25_u32).expect("b");
        let c = map.insert(30_u32).expect("c");

        map.retain(|_, v| *v >= 20);
        assert_eq!(map.len(), 2);
        assert_eq!(map.get(a), None);
        assert_eq!(map.get(b), Some(&25));
        assert_eq!(map.get(c), Some(&30));

        map.clear();
        assert!(map.is_empty());
        assert_eq!(map.get(b), None);
        assert_eq!(map.get(c), None);
    }

    #[test]
    fn permanently_retires_slot_when_generation_wraps_to_zero() {
        let mut map = SlotMap::new();
        let k = map.insert("first").expect("insert");
        map.slots[0].generation = u32::MAX;
        let wrapped_key = SlotKey {
            slot: k.slot,
            generation: u32::MAX,
            _marker: core::marker::PhantomData,
        };
        assert_eq!(map.remove(wrapped_key), Some("first"));
        assert_eq!(map.slots[0].generation, 0, "retired slot holds generation 0");
        let k2 = map.insert("second").expect("insert new slot");
        assert_ne!(k2.slot_index(), 0, "retired slot must never be reused");
    }
}
