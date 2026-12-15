//! Pure stream-style iterator adapters: distinct, group, chunk, and sort.
//!
//! Everything here is an ordinary [`Iterator`] adapter or an eager fold over
//! one; there is no channel DSL and no spawning, so the adapters compose with
//! `filter`, `map`, `skip`, and `take` from the standard prelude.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashSet};
use std::hash::Hash;

/// Lazy adapter yielding each item once per distinct key, in first-seen order.
#[derive(Debug)]
pub struct Distinct<I, F, K> {
    inner: I,
    key_fn: F,
    seen: HashSet<K>,
}

impl<T, I, F, K> Iterator for Distinct<I, F, K>
where
    I: Iterator<Item = T>,
    F: FnMut(&T) -> K,
    K: Eq + Hash,
{
    type Item = T;

    fn next(&mut self) -> Option<T> {
        loop {
            let item = self.inner.next()?;
            let key = (self.key_fn)(&item);
            if self.seen.insert(key) {
                return Some(item);
            }
        }
    }
}

/// Lazy adapter grouping consecutive items into fixed-size vectors.
#[derive(Debug)]
pub struct Chunked<I> {
    inner: I,
    size: usize,
}

impl<T, I> Iterator for Chunked<I>
where
    I: Iterator<Item = T>,
{
    type Item = Vec<T>;

    fn next(&mut self) -> Option<Vec<T>> {
        let mut chunk = Vec::with_capacity(self.size.min(1024));
        for _ in 0..self.size {
            match self.inner.next() {
                Some(item) => chunk.push(item),
                None => break,
            }
        }
        (!chunk.is_empty()).then_some(chunk)
    }
}

/// Extension trait adding stream-style operations to every iterator.
pub trait StreamOpsExt<T>: Iterator<Item = T> + Sized {
    /// Yields only the first item per distinct key (see [`Distinct`]).
    fn distinct_by<F, K>(self, key_fn: F) -> Distinct<Self, F, K>
    where
        F: FnMut(&T) -> K,
        K: Eq + Hash,
    {
        Distinct { inner: self, key_fn, seen: HashSet::new() }
    }

    /// Yields only the first occurrence of each item value.
    fn distinct(self) -> Distinct<Self, fn(&T) -> T, T>
    where
        T: Clone + Eq + Hash,
    {
        self.distinct_by(Clone::clone)
    }

    /// Groups every item under its key, preserving encounter order per group.
    fn group_by<F, K>(self, mut key_fn: F) -> BTreeMap<K, Vec<T>>
    where
        F: FnMut(&T) -> K,
        K: Ord,
    {
        let mut groups: BTreeMap<K, Vec<T>> = BTreeMap::new();
        for item in self {
            groups.entry(key_fn(&item)).or_default().push(item);
        }
        groups
    }

    /// Yields consecutive vectors of up to `size` items (minimum 1; the
    /// reservation is capped so huge sizes cannot exhaust memory).
    fn chunked(self, size: usize) -> Chunked<Self> {
        Chunked { inner: self, size: size.max(1) }
    }

    /// Collects the stream into a vector sorted with `compare` (stable).
    fn sorted_by<F>(self, mut compare: F) -> Vec<T>
    where
        F: FnMut(&T, &T) -> Ordering,
    {
        let mut items: Vec<T> = self.collect();
        items.sort_by(|left, right| compare(left, right));
        items
    }

    /// Collects the stream into a vector sorted by natural order (stable).
    fn sorted(self) -> Vec<T>
    where
        T: Ord,
    {
        self.sorted_by(Ord::cmp)
    }
}

impl<T, I> StreamOpsExt<T> for I where I: Iterator<Item = T> {}

#[cfg(test)]
mod tests {
    use super::StreamOpsExt;
    use std::cmp::Ordering;
    use std::collections::BTreeMap;

    #[test]
    fn distinct_keeps_first_occurrence_in_order() {
        let input = ["a", "b", "a", "c", "b", "a"];
        let out: Vec<&str> = input.into_iter().distinct().collect();
        assert_eq!(out, ["a", "b", "c"]);
    }

    #[test]
    fn distinct_by_uses_the_extracted_key() {
        let input = ["Apple", "apricot", "Banana", "berry", "Avocado"];
        let out: Vec<&str> = input
            .into_iter()
            .distinct_by(|word| word.chars().next().map_or('?', |c| c.to_ascii_lowercase()))
            .collect();
        assert_eq!(out, ["Apple", "Banana"]);
    }

    #[test]
    fn group_by_collects_every_item_under_its_key() {
        let input = [("fruit", 1), ("veg", 2), ("fruit", 3), ("fruit", 4), ("veg", 5)];
        let groups = input.into_iter().group_by(|(kind, _count)| String::from(*kind));
        let expected = BTreeMap::from([
            (String::from("fruit"), vec![("fruit", 1), ("fruit", 3), ("fruit", 4)]),
            (String::from("veg"), vec![("veg", 2), ("veg", 5)]),
        ]);
        assert_eq!(groups, expected);
    }

    #[test]
    fn chunked_yields_full_chunks_and_a_final_partial_one() {
        let chunks: Vec<Vec<u32>> = (1..=7_u32).chunked(3).collect();
        assert_eq!(chunks, [vec![1, 2, 3], vec![4, 5, 6], vec![7]]);
        let singles: Vec<Vec<u32>> = (1..=3_u32).chunked(0).collect();
        assert_eq!(singles, [vec![1], vec![2], vec![3]], "zero size clamps to one");
        let empty: Vec<Vec<u32>> = std::iter::empty::<u32>().chunked(2).collect();
        assert!(empty.is_empty(), "empty stream yields no chunks");
    }

    #[test]
    fn sorted_variants_collect_in_order() {
        assert_eq!([3, 1, 2].into_iter().sorted(), [1, 2, 3]);
        let by_len = ["ccc", "a", "bb"]
            .into_iter()
            .sorted_by(|left, right| left.len().cmp(&right.len()).then_with(|| Ordering::Equal));
        assert_eq!(by_len, ["a", "bb", "ccc"]);
    }

    #[test]
    fn stream_ops_compose_with_filter_skip_and_take() {
        let out: Vec<Vec<u32>> = (0..20_u32)
            .filter(|value| value % 2 == 0)
            .skip(1)
            .take(6)
            .distinct()
            .chunked(2)
            .collect();
        assert_eq!(out, [vec![2, 4], vec![6, 8], vec![10, 12]]);
    }
}
