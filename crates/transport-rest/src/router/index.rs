//! Registration-time route index: buckets by first exact segment, then method.
//!
//! Built incrementally in `add_route` (after the duplicate assert and the
//! push), so every reader sees a complete index. Routes whose first segment
//! is a param, a wildcard, or absent (root) live in the global bucket.

use std::collections::{BTreeMap, HashMap};

use super::pattern::Segment;

/// Builds a canonical static key when every segment is an ASCII exact literal without `%`.
pub(super) fn exact_static_key(segments: &[Segment]) -> Option<String> {
    let mut parts = Vec::with_capacity(segments.len());
    for seg in segments {
        match seg {
            Segment::Exact(lit) if lit.is_ascii() && !lit.contains('%') => parts.push(lit.as_str()),
            _ => return None,
        }
    }
    Some(parts.join("/"))
}

#[derive(Debug, Clone, Default)]
pub(super) struct RouteIndex {
    /// Exact first segment -> method -> ascending registration indices.
    by_segment: BTreeMap<String, BTreeMap<String, Vec<usize>>>,
    /// Method -> ascending registration indices (param/wildcard/root first).
    global: BTreeMap<String, Vec<usize>>,
    /// Method -> canonical static path (no params/wildcards) -> route index.
    static_exact: HashMap<String, HashMap<String, usize>>,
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

    /// Registers a fully static route for O(1) exact-path lookup.
    pub(super) fn insert_static_exact(&mut self, idx: usize, method: &str, canonical_path: String) {
        self.static_exact
            .entry(String::from(method))
            .or_default()
            .entry(canonical_path)
            .or_insert(idx);
    }

    /// Looks up a fully static route index in O(1) without splitting segments.
    pub(super) fn exact_static(&self, method: &str, canonical_path: &str) -> Option<usize> {
        self.static_exact.get(method).and_then(|paths| paths.get(canonical_path).copied())
    }

    /// Every method's ascending global-bucket indices.
    pub(super) fn global_methods(&self) -> impl Iterator<Item = &[usize]> {
        self.global.values().map(Vec::as_slice)
    }
}

#[cfg(test)]
mod tests {
    use super::super::Router;

    #[test]
    fn static_exact_fast_path_preserves_precedence_case_and_rebuild() {
        let mut router = Router::new();
        router.add_route("GET", "/users/:id", "param");
        router.add_route("GET", "/users/me", "exact");
        let hit = router.match_route("GET", "/users/me").expect("exact match");
        assert_eq!(*hit.handler, "exact");
        assert!(hit.params.is_empty());
        let query_hit = router.match_route("GET", "/users/me?active=1").expect("falls through to param");
        assert_eq!(*query_hit.handler, "param", "raw query falls through to standard scanner");
        let param_hit = router.match_route("GET", "/users/42").expect("param match");
        assert_eq!(*param_hit.handler, "param");
        assert_eq!(param_hit.params.get("id").map(String::as_str), Some("42"));

        let mut ci = Router::new();
        ci.add_route("GET", "/Api/V1/Status", "ci_exact");
        ci.enable_case_insensitive();
        let ci_hit = ci.match_route("get", "/api/v1/status/").expect("ci exact match after rebuild_index");
        assert_eq!(*ci_hit.handler, "ci_exact");
    }
}
