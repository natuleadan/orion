//! Opt-in startup route conflict and shadowing detector.

use crate::error::RestError;

use super::pattern::{MatchOptions, Segment};
use super::segments::segments_conflict;
use super::Router;

/// Policy governing how [`Router::check_conflicts`] reacts to detected overlaps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum RouteConflictPolicy {
    /// Skip conflict reporting and return an empty report.
    #[default]
    Ignore,
    /// Return every detected conflict without failing startup.
    Warn,
    /// Reject startup with [`RestError::BadRequest`] if any conflict exists.
    Error,
}

/// Classification of a detected route overlap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RouteConflictKind {
    /// Two routes match the exact same structural pattern under the same method.
    Duplicate,
    /// A broader wildcard or parameter route overlaps a more specific route.
    Shadowed,
}

/// One detected route conflict or shadowing overlap between two registered routes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RouteConflict {
    /// Whether the overlap is an exact duplicate or a shadowing wildcard/parameter.
    pub kind: RouteConflictKind,
    /// Upper-cased HTTP method shared by both routes.
    pub method: String,
    /// Earlier registered route pattern.
    pub existing_pattern: String,
    /// Later registered route pattern.
    pub candidate_pattern: String,
    /// Human-readable explanation of the overlap.
    pub detail: String,
}

impl<H> Router<H> {
    /// Scans all registered routes for structural duplicates and wildcard/parameter shadowing.
    #[must_use]
    pub fn detect_conflicts(&self) -> Vec<RouteConflict> {
        let options = MatchOptions {
            insensitive: self.case_insensitive,
            constraints: &self.constraints,
        };
        let mut conflicts = Vec::new();
        for (i, existing) in self.routes.iter().enumerate() {
            for candidate in self.routes.iter().skip(i + 1) {
                if existing.method != candidate.method {
                    continue;
                }
                if let Some(conflict) = classify_pair(
                    &existing.method,
                    &existing.pattern,
                    &existing.segments,
                    &candidate.pattern,
                    &candidate.segments,
                    &options,
                ) {
                    conflicts.push(conflict);
                }
            }
        }
        conflicts
    }

    /// Evaluates route conflicts according to `policy`.
    ///
    /// # Errors
    ///
    /// Returns [`RestError::BadRequest`] when `policy` is [`RouteConflictPolicy::Error`]
    /// and at least one conflict is present.
    pub fn check_conflicts(&self, policy: RouteConflictPolicy) -> Result<Vec<RouteConflict>, RestError> {
        match policy {
            RouteConflictPolicy::Ignore => Ok(Vec::new()),
            RouteConflictPolicy::Warn => Ok(self.detect_conflicts()),
            RouteConflictPolicy::Error => {
                let found = self.detect_conflicts();
                if found.is_empty() {
                    Ok(found)
                } else {
                    Err(RestError::BadRequest("route conflict detected"))
                }
            }
        }
    }
}

fn classify_pair(
    method: &str,
    existing_pattern: &str,
    existing: &[Segment],
    candidate_pattern: &str,
    candidate: &[Segment],
    options: &MatchOptions<'_>,
) -> Option<RouteConflict> {
    if segments_conflict(existing, candidate, options) {
        return Some(RouteConflict {
            kind: RouteConflictKind::Duplicate,
            method: String::from(method),
            existing_pattern: String::from(existing_pattern),
            candidate_pattern: String::from(candidate_pattern),
            detail: String::from("identical structural route pattern"),
        });
    }
    if let Some(detail) = wildcard_shadow_detail(existing, candidate, options)
        .or_else(|| wildcard_shadow_detail(candidate, existing, options))
        .or_else(|| param_shadow_detail(existing, candidate, options))
    {
        return Some(RouteConflict {
            kind: RouteConflictKind::Shadowed,
            method: String::from(method),
            existing_pattern: String::from(existing_pattern),
            candidate_pattern: String::from(candidate_pattern),
            detail: String::from(detail),
        });
    }
    None
}

fn wildcard_shadow_detail(
    broader: &[Segment],
    other: &[Segment],
    options: &MatchOptions<'_>,
) -> Option<&'static str> {
    let wild_pos = broader
        .iter()
        .position(|seg| matches!(seg, Segment::Wildcard(_) | Segment::WildcardRequired(_)))?;
    let required = matches!(broader[wild_pos], Segment::WildcardRequired(_));
    let other_has_wildcard = other
        .iter()
        .any(|seg| matches!(seg, Segment::Wildcard(_) | Segment::WildcardRequired(_)));
    if (required && !other_has_wildcard && other.len() <= wild_pos) || other.len() < wild_pos {
        return None;
    }
    for (a, b) in broader[..wild_pos].iter().zip(other[..wild_pos].iter()) {
        if !segment_pair_overlaps(a, b, options) {
            return None;
        }
    }
    if other[wild_pos..].iter().any(is_version_segment) {
        return Some("wildcard route overlaps versioned route prefix");
    }
    Some("wildcard route shadows overlapping route")
}

fn param_shadow_detail(
    a: &[Segment],
    b: &[Segment],
    options: &MatchOptions<'_>,
) -> Option<&'static str> {
    if a.len() != b.len() {
        return None;
    }
    let mut saw_param_vs_specific = false;
    for (left, right) in a.iter().zip(b.iter()) {
        if !segment_pair_overlaps(left, right, options) {
            return None;
        }
        let one_param = matches!(left, Segment::Param(_)) ^ matches!(right, Segment::Param(_));
        if one_param {
            saw_param_vs_specific = true;
        }
    }
    saw_param_vs_specific.then_some("parameter segment overlaps exact or constrained route")
}

fn segment_pair_overlaps(left: &Segment, right: &Segment, options: &MatchOptions<'_>) -> bool {
    match (left, right) {
        (Segment::Exact(a), Segment::Exact(b)) => {
            if options.insensitive { a.eq_ignore_ascii_case(b) } else { a == b }
        }
        _ => true,
    }
}

fn is_version_segment(seg: &Segment) -> bool {
    matches!(
        seg,
        Segment::Exact(lit)
            if lit.starts_with('v') && lit.len() > 1 && lit[1..].bytes().all(|b| b.is_ascii_digit())
    )
}

#[cfg(test)]
mod tests {
    use super::{RouteConflictKind, RouteConflictPolicy};
    use crate::router::Router;

    #[test]
    fn detects_wildcard_and_param_shadowing_with_opt_in_policies() {
        let mut router = Router::new();
        router.add_route("GET", "/v1/users", "exact_v1");
        router.add_route("GET", "/*rest", "catch_all");
        router.add_route("GET", "/items/:id", "param");
        router.add_route("GET", "/items/featured", "exact_item");

        let conflicts = router.detect_conflicts();
        assert!(
            conflicts.iter().any(|c| c.kind == RouteConflictKind::Shadowed && c.existing_pattern == "/v1/users" && c.candidate_pattern == "/*rest"),
            "wildcard must flag overlap with versioned exact route: {conflicts:?}"
        );
        assert!(
            conflicts.iter().any(|c| c.kind == RouteConflictKind::Shadowed && c.existing_pattern == "/items/:id" && c.candidate_pattern == "/items/featured"),
            "param must flag overlap with exact sibling: {conflicts:?}"
        );
        assert_eq!(router.check_conflicts(RouteConflictPolicy::Ignore).expect("ignore ok").len(), 0);
        assert_ne!(router.check_conflicts(RouteConflictPolicy::Warn).expect("warn ok").len(), 0);
        assert!(router.check_conflicts(RouteConflictPolicy::Error).is_err());
    }

    #[test]
    fn disjoint_routes_pass_error_policy_cleanly() {
        let mut router = Router::new();
        router.add_route("GET", "/alpha", 1);
        router.add_route("GET", "/beta", 2);
        router.add_route("POST", "/alpha", 3);
        assert_eq!(router.check_conflicts(RouteConflictPolicy::Error).expect("no conflicts").len(), 0);
    }
}
