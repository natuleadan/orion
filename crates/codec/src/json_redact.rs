//! Path-based structured [`JsonValue`] redactor (`#![no_std]` + `alloc`).
//!
//! Supports exact dotted paths (`user.password`), single-level wildcards (`items.*.secret`),
//! and recursive wildcards (`**.token`) with depth-bounded traversal.

use alloc::string::String;
use alloc::vec::Vec;

use crate::json::JsonValue;

const DEFAULT_REPLACEMENT: &str = "[REDACTED]";
const DEFAULT_MAX_DEPTH: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
enum PathSegment {
    Exact(String),
    AnySingle,
    AnyRecursive,
}

/// Depth-bounded path redactor for [`JsonValue`] trees.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonRedactor {
    patterns: Vec<Vec<PathSegment>>,
    replacement: String,
    max_depth: usize,
}

impl Default for JsonRedactor {
    fn default() -> Self {
        Self::new()
    }
}

impl JsonRedactor {
    /// Creates an empty [`JsonRedactor`] with replacement `"[REDACTED]"` and `max_depth = 64`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            patterns: Vec::new(),
            replacement: String::from(DEFAULT_REPLACEMENT),
            max_depth: DEFAULT_MAX_DEPTH,
        }
    }

    /// Overrides the replacement string written to redacted leaves.
    #[must_use]
    pub fn with_replacement(mut self, replacement: impl Into<String>) -> Self {
        self.replacement = replacement.into();
        self
    }

    /// Overrides the maximum recursion depth (clamped to `>= 1`).
    #[must_use]
    pub fn with_max_depth(mut self, max_depth: usize) -> Self {
        self.max_depth = max_depth.max(1);
        self
    }

    /// Registers a dotted path pattern (`a.b`, `items.*.secret`, `**.token`).
    pub fn redact_path(&mut self, pattern: &str) -> &mut Self {
        let mut segs: Vec<PathSegment> = Vec::new();
        for seg in pattern.split('.').filter(|s| !s.is_empty()) {
            let parsed = match seg {
                "*" => PathSegment::AnySingle,
                "**" => PathSegment::AnyRecursive,
                other => PathSegment::Exact(String::from(other)),
            };
            if matches!(parsed, PathSegment::AnyRecursive)
                && matches!(segs.last(), Some(PathSegment::AnyRecursive))
            {
                continue;
            }
            segs.push(parsed);
        }
        if !segs.is_empty() {
            self.patterns.push(segs);
        }
        self
    }

    /// Builder variant of [`Self::redact_path`].
    #[must_use]
    pub fn with_path(mut self, pattern: &str) -> Self {
        self.redact_path(pattern);
        self
    }

    /// Returns a redacted clone of `value`.
    #[must_use]
    pub fn redact(&self, value: &JsonValue) -> JsonValue {
        let mut cloned = value.clone();
        self.redact_in_place(&mut cloned);
        cloned
    }

    /// Redacts matching leaves of `value` in place.
    pub fn redact_in_place(&self, value: &mut JsonValue) {
        if self.patterns.is_empty() {
            return;
        }
        let mut trail = Vec::new();
        self.visit(value, &mut trail, 0);
    }

    fn visit(&self, node: &mut JsonValue, trail: &mut Vec<String>, depth: usize) {
        if depth >= self.max_depth {
            return;
        }
        match node {
            JsonValue::Object(map) => {
                for (key, val) in map.iter_mut() {
                    trail.push(key.clone());
                    if self.matches_any(trail) {
                        *val = JsonValue::String(self.replacement.clone());
                    } else {
                        self.visit(val, trail, depth + 1);
                    }
                    let _ = trail.pop();
                }
            }
            JsonValue::Array(items) => {
                for item in items.iter_mut() {
                    trail.push(String::from("*"));
                    if self.matches_any(trail) {
                        *item = JsonValue::String(self.replacement.clone());
                    } else {
                        self.visit(item, trail, depth + 1);
                    }
                    let _ = trail.pop();
                }
            }
            _ => {}
        }
    }

    fn matches_any(&self, trail: &[String]) -> bool {
        self.patterns
            .iter()
            .any(|pattern| match_segments(pattern, trail))
    }
}

fn match_segments(pattern: &[PathSegment], trail: &[String]) -> bool {
    match (pattern.first(), trail.first()) {
        (None, None) => true,
        (Some(PathSegment::AnyRecursive), _) => {
            if match_segments(&pattern[1..], trail) {
                return true;
            }
            !trail.is_empty() && match_segments(pattern, &trail[1..])
        }
        (Some(PathSegment::AnySingle), Some(_)) => match_segments(&pattern[1..], &trail[1..]),
        (Some(PathSegment::Exact(expected)), Some(actual)) => {
            expected == actual && match_segments(&pattern[1..], &trail[1..])
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::JsonRedactor;
    use crate::json::{JsonValue, parse_json, to_json_string};

    #[test]
    fn redacts_exact_single_wildcard_and_recursive_paths_preserving_siblings() {
        let raw = parse_json(
            r#"{"user":{"name":"alice","password":"p1"},"items":[{"secret":"s1","id":1},{"secret":"s2","id":2}],"deep":{"nested":{"token":"t99","ok":true}}}"#,
        )
        .expect("json");
        let redactor = JsonRedactor::new()
            .with_path("user.password")
            .with_path("items.*.secret")
            .with_path("**.token");
        let out = redactor.redact(&raw);
        let serialized = to_json_string(&out).expect("serialize");
        assert!(!serialized.contains("p1"), "password redacted: {serialized}");
        assert!(!serialized.contains("s1"), "item 0 secret redacted: {serialized}");
        assert!(!serialized.contains("s2"), "item 1 secret redacted: {serialized}");
        assert!(!serialized.contains("t99"), "deep token redacted: {serialized}");
        assert!(serialized.contains("alice"), "non-secret preserved: {serialized}");
        assert!(serialized.contains("\"ok\":true"), "sibling preserved: {serialized}");
        assert!(matches!(out, JsonValue::Object(_)));

        let shallow = JsonRedactor::new().with_max_depth(1).with_path("**.token");
        let shallow_out = to_json_string(&shallow.redact(&raw)).expect("shallow");
        assert!(shallow_out.contains("t99"), "depth=1 stops before deep.nested.token");
    }
}
