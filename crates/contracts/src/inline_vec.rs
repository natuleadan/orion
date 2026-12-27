//! Zero-unsafe inline-backed vector for small bounded hot-path lists.

use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};

/// Stack-inline vector storing up to `N` `Copy` elements without heap
/// allocation, spilling transparently to a `Vec<T>` when capacity exceeds `N`.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum InlineVec<T: Copy, const N: usize> {
    /// Empty collection (zero heap allocation).
    Empty,
    /// Inline fixed-capacity storage.
    Inline {
        /// Backing array; elements `0..len` are initialized.
        buf: [T; N],
        /// Number of live elements in `buf`.
        len: usize,
    },
    /// Heap-backed storage after spilling past `N`.
    Heap(Vec<T>),
}

impl<T: Copy, const N: usize> Default for InlineVec<T, N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Copy, const N: usize> InlineVec<T, N> {
    /// Creates an empty [`InlineVec`] without allocating.
    #[must_use]
    pub const fn new() -> Self {
        Self::Empty
    }

    /// Number of stored elements.
    #[must_use]
    pub const fn len(&self) -> usize {
        match self {
            Self::Empty => 0,
            Self::Inline { len, .. } => *len,
            Self::Heap(vec) => vec.len(),
        }
    }

    /// Returns `true` when the collection has no elements.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns `true` when elements are currently stored on the heap.
    #[must_use]
    pub const fn is_spilled(&self) -> bool {
        matches!(self, Self::Heap(_))
    }

    /// Appends `value`, spilling to the heap only when `len == N`.
    pub fn push(&mut self, value: T) {
        match self {
            Self::Empty => {
                if N == 0 {
                    *self = Self::Heap(alloc::vec![value]);
                } else {
                    *self = Self::Inline {
                        buf: [value; N],
                        len: 1,
                    };
                }
            }
            Self::Inline { buf, len } => {
                if *len < N {
                    buf[*len] = value;
                    *len += 1;
                } else {
                    let mut vec = Vec::with_capacity(N.saturating_mul(2).max(1));
                    vec.extend_from_slice(&buf[..*len]);
                    vec.push(value);
                    *self = Self::Heap(vec);
                }
            }
            Self::Heap(vec) => vec.push(value),
        }
    }

    /// Removes and returns the last element, if any.
    pub fn pop(&mut self) -> Option<T> {
        match self {
            Self::Empty => None,
            Self::Inline { buf, len } => {
                if *len == 0 {
                    *self = Self::Empty;
                    return None;
                }
                *len -= 1;
                let item = buf[*len];
                if *len == 0 {
                    *self = Self::Empty;
                }
                Some(item)
            }
            Self::Heap(vec) => vec.pop(),
        }
    }

    /// Clears all elements while preserving any allocated heap capacity.
    pub fn clear(&mut self) {
        match self {
            Self::Empty => {}
            Self::Inline { .. } => *self = Self::Empty,
            Self::Heap(vec) => vec.clear(),
        }
    }

    /// Views the stored elements as a slice.
    #[must_use]
    pub fn as_slice(&self) -> &[T] {
        match self {
            Self::Empty => &[],
            Self::Inline { buf, len } => &buf[..*len],
            Self::Heap(vec) => vec.as_slice(),
        }
    }

    /// Views the stored elements as a mutable slice.
    #[must_use]
    pub fn as_mut_slice(&mut self) -> &mut [T] {
        match self {
            Self::Empty => &mut [],
            Self::Inline { buf, len } => &mut buf[..*len],
            Self::Heap(vec) => vec.as_mut_slice(),
        }
    }
}

impl<T: Copy, const N: usize> Deref for InlineVec<T, N> {
    type Target = [T];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl<T: Copy, const N: usize> DerefMut for InlineVec<T, N> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.as_mut_slice()
    }
}

impl<T: Copy + PartialEq, const N: usize> PartialEq for InlineVec<T, N> {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl<T: Copy + Eq, const N: usize> Eq for InlineVec<T, N> {}

#[cfg(test)]
mod tests {
    use super::InlineVec;

    #[test]
    fn inline_storage_stays_on_stack_until_capacity_then_spills() {
        let mut list: InlineVec<u32, 4> = InlineVec::new();
        assert!(list.is_empty());
        assert!(!list.is_spilled());
        for i in 0..4_u32 {
            list.push(i);
            assert!(!list.is_spilled());
        }
        assert_eq!(list.as_slice(), &[0, 1, 2, 3]);
        list.push(4);
        assert!(list.is_spilled());
        assert_eq!(list.as_slice(), &[0, 1, 2, 3, 4]);
        assert_eq!(list.pop(), Some(4));
        list.clear();
        assert!(list.is_empty());
    }
}
