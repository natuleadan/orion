//! Registration-time route index: buckets by first exact segment, then method.
//!
//! Built incrementally in `add_route` (after the duplicate assert and the
//! push), so every reader sees a complete index. Routes whose first segment
//! is a param, a wildcard, or absent (root) live in the global bucket.

use std::collections::BTreeMap;

#[derive(Debug, Clone, Default)]
pub(super) struct RouteIndex {
    /// Exact first segment -> method -> ascending registration indices.
    by_segment: BTreeMap<String, BTreeMap<String, Vec<usize>>>,
    /// Method -> ascending registration indices (param/wildcard/root first).
    global: BTreeMap<String, Vec<usize>>,
}

impl RouteIndex {
    /// Indexes route `idx` under `method`. `first_exact` is the literal first
    /// segment when it is `Exact`, or `None` for the global bucket.
    pub(super) fn insert(&mut self, idx: usize, method: &str, first_exact: Option<&str>) {
        match first_exact {
            Some(lit) => {
                self.by_segment
                    .entry(String::from(lit))
                    .or_default()
                    .entry(String::from(method))
                    .or_default()
                    .push(idx);
            }
            None => {
                self.global.entry(String::from(method)).or_default().push(idx);
            }
        }
    }

    /// Ascending indices for `(method, exact first segment)`.
    pub(super) fn exact_for(&self, method: &str, first: &str) -> &[usize] {
        match self.by_segment.get(first).and_then(|by_method| by_method.get(method)) {
            Some(indices) => indices.as_slice(),
            None => &[],
        }
    }

    /// Ascending global-bucket indices for `method`.
    pub(super) fn global_for(&self, method: &str) -> &[usize] {
        match self.global.get(method) {
            Some(indices) => indices.as_slice(),
            None => &[],
        }
    }

    /// Every method's ascending indices for an exact first segment.
    pub(super) fn segment_methods(&self, first: &str) -> impl Iterator<Item = &[usize]> {
        self.by_segment
            .get(first)
            .map(|by_method| by_method.values().map(Vec::as_slice))
            .into_iter()
            .flatten()
    }

    /// Every method's ascending global-bucket indices.
    pub(super) fn global_methods(&self) -> impl Iterator<Item = &[usize]> {
        self.global.values().map(Vec::as_slice)
    }
}
