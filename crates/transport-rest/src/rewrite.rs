//! Declarative internal path rewriting applied before routing.
//!
//! Rules are ordered exact / `:param` / trailing-`/*` patterns mirroring
//! the redirect table's matcher. Resolution is a single first-match pass
//! (no chaining, so no loops), targets must be rooted paths that pass
//! canonicalization, and self-mapping rules are rejected at insert time.

use crate::error::RestError;
use crate::redirect::redirect_match::match_redirect_pattern;

/// Ordered rewrite rules applied once at dispatch.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RewriteTable {
    rules: Vec<(String, String)>,
}

impl RewriteTable {
    /// Creates an empty rewrite table (no rewriting, default).
    #[must_use]
    pub fn new() -> Self {
        Self { rules: Vec::new() }
    }

    /// Registers one rewrite from `pattern` to `target`.
    ///
    /// Patterns are exact paths (`/old`), `:param` segments
    /// (`/user/:id`), or trailing wildcards (`/old/*`). The target must
    /// be a rooted path (query allowed) that canonicalizes cleanly: no
    /// backslash, no dot segment (raw or percent-encoded), no empty
    /// segments beyond single slashes.
    ///
    /// # Errors
    ///
    /// Returns [`RestError::BadRequest`] on an unsafe pattern or target,
    /// or when the rule maps a path onto itself.
    pub fn insert(&mut self, pattern: &str, target: &str) -> Result<(), RestError> {
        if !pattern.starts_with('/')
            || pattern.contains('?')
            || pattern.contains('#')
            || pattern.bytes().any(|b| b <= 0x20 || b == 0x7f)
        {
            return Err(RestError::BadRequest("unsafe rewrite pattern"));
        }
        let (target_path, _) = target.split_once('?').unwrap_or((target, ""));
        if !target_path.starts_with('/')
            || target.contains('\\')
            || target_path.contains("//")
            || target.bytes().any(|b| b <= 0x20 || b == 0x7f)
            || orion_security::canonicalize_path(target_path).is_err()
        {
            return Err(RestError::BadRequest("unsafe rewrite target"));
        }
        if pattern == target_path {
            return Err(RestError::BadRequest("rewrite rule maps a path onto itself"));
        }
        self.rules.push((String::from(pattern), String::from(target)));
        Ok(())
    }

    /// Resolves `path` (optionally carrying a query) through the first
    /// matching rule. The inbound query is preserved verbatim. Returns
    /// `None` when no rule matches; applied at most once (no chaining).
    #[must_use]
    pub fn resolve(&self, path: &str) -> Option<String> {
        let (head, query) = path.split_once('?').unwrap_or((path, ""));
        for (pattern, target) in &self.rules {
            if let Some(rewritten) = match_redirect_pattern(pattern, head, target) {
                if query.is_empty() {
                    return Some(rewritten);
                }
                let separator = if rewritten.contains('?') { '&' } else { '?' };
                return Some(format!("{rewritten}{separator}{query}"));
            }
        }
        None
    }

    /// Returns `true` when no rules are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::RewriteTable;

    #[test]
    fn rewrite_first_match_wins_once_without_chaining() {
        let mut table = RewriteTable::new();
        table.insert("/old", "/new").expect("exact");
        table.insert("/new", "/final").expect("chain bait");
        table.insert("/user/:id", "/users/:id/profile").expect("param");
        table.insert("/assets/*", "/cdn/*").expect("wildcard");
        assert_eq!(table.resolve("/old"), Some(String::from("/new")), "one hop only, no chain to /final");
        assert_eq!(table.resolve("/user/42"), Some(String::from("/users/42/profile")));
        assert_eq!(table.resolve("/assets/a/b.css"), Some(String::from("/cdn/a/b.css")));
        assert_eq!(table.resolve("/other"), None);
        assert_eq!(table.resolve("/old?x=1"), Some(String::from("/new?x=1")), "query preserved");
    }

    #[test]
    fn rewrite_rejects_unsafe_patterns_targets_and_self_maps() {
        let mut table = RewriteTable::new();
        assert!(table.insert("relative", "/new").is_err());
        assert!(table.insert("/old", "https://evil.example/x").is_err(), "absolute targets rejected");
        assert!(table.insert("/old", "/a/../admin").is_err());
        assert!(table.insert("/old", "/a/%2e%2e/admin").is_err());
        assert!(table.insert("/old", "/\\evil.example").is_err());
        assert!(table.insert("/same", "/same").is_err(), "self-mapping rule rejected");
        assert!(table.insert("/ok", "/fine//path").is_err(), "empty segments rejected by canonicalization");
        assert!(table.is_empty());
    }
}
