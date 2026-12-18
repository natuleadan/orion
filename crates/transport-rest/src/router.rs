//! Radix/segment router (`exact >:param > *rest`) with OWASP path extractors.
//!
//! Preconditions and egress guards live in `preconditions` and are re-exported
//! here so existing `router::` paths keep resolving.

use std::collections::{BTreeMap, BTreeSet};

use crate::error::RestError;
use crate::extract::query_is_safe;

mod segments;
use segments::{Segment, match_segments, segments_conflict, split_path};
pub use segments::{DuplicateParamPolicy, MAX_FORM_VALUES, parse_constrained_param, parse_form_urlencoded, parse_query_strict, parse_uuid_param};

/// Route match with extracted path parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteMatch<'a, H> {
 /// Matched handler value.
    pub handler: &'a H,
 /// Extracted `:param` and `*rest` captures.
    pub params: BTreeMap<String, String>,
 /// Policy attached to the matched route.
    pub policy: &'a RoutePolicy,
}

/// Per-route policy carried by [`Router`] matches.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoutePolicy {
 /// Per-route request body cap in bytes (overrides the pipeline default).
    pub max_bytes: Option<u64>,
 /// Names a policy group for downstream CORS/CSRF/CSP wiring.
    pub group: Option<String>,
 /// Opt-in: answer `307` when only the trailing slash differs from a registered route.
    pub trailing_slash_redirect: bool,
}

impl RoutePolicy {
 /// Creates an empty per-route policy (pipeline defaults apply).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_bytes: None,
            group: None,
            trailing_slash_redirect: false,
        }
    }

 /// Overrides the request body cap for the route.
    #[must_use]
    pub fn with_max_bytes(mut self, max_bytes: u64) -> Self {
        self.max_bytes = Some(max_bytes);
        self
    }

 /// Enables the opt-in `307` trailing-slash redirect for this route.
    #[must_use]
    pub fn with_trailing_slash_redirect(mut self) -> Self {
        self.trailing_slash_redirect = true;
        self
    }

 /// Tags the route with a policy group name for downstream wiring.
    #[must_use]
    pub fn with_group(mut self, group: &str) -> Self {
        self.group = Some(String::from(group));
        self
    }
}

/// A named group of routes sharing one [`RoutePolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteGroup {
    prefix: String,
    policy: RoutePolicy,
}

impl RouteGroup {
 /// Creates a group binding `prefix` to `policy`.
    #[must_use]
    pub fn new(prefix: &str, policy: RoutePolicy) -> Self {
        Self {
            prefix: String::from(prefix),
            policy,
        }
    }
}

/// Prepends a group prefix to a relative route pattern, idempotently.
fn join_group_prefix(prefix: &str, pattern: &str) -> String {
    let trimmed = prefix.trim_matches('/');
    if trimmed.is_empty() {
        return String::from(pattern);
    }
    let relative = pattern.trim_start_matches('/');
    if relative == trimmed || relative.starts_with(&format!("{trimmed}/")) {
        return String::from(pattern);
    }
    format!("/{trimmed}/{relative}")
}

#[derive(Debug, Clone)]
struct RouteEntry<H> {
    method: String,
    segments: Vec<Segment>,
    handler: H,
    policy: RoutePolicy,
    trailing_slash: bool,
}

/// Deterministic REST router enforcing exact precedence: `exact >:param > *rest`.
#[derive(Debug, Clone, Default)]
pub struct Router<H> {
    routes: Vec<RouteEntry<H>>,
}

/// Resolution of a method/path pair before handler dispatch.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RouteResolution {
    /// The requested method matches a route.
    Matched,
    /// `HEAD` falls back to an existing `GET` route.
    HeadFallback,
    /// The path exists but the requested method is disallowed.
    MethodNotAllowed {
        /// Sorted `Allow` header value for this path.
        allow: String,
    },
    /// The path matches only with the opposite trailing slash; redirect `307` preserving the query when safe.
    TrailingSlashRedirect {
        /// Canonical target path (with query preserved when validated).
        location: String,
    },
    /// The path contains a malformed or non-UTF-8 percent-encoded parameter.
    BadRequest,
    /// No route matches the path.
    NotFound,
}

impl<H> Router<H> {
 /// Creates an empty [`Router`].
    pub fn new() -> Self {
        Self { routes: Vec::new() }
    }

 /// Registers a route for `method` and `pattern` (e.g. `"/users/:id"` or `"/files/*rest"`).
    ///
    /// # Panics
    ///
    /// Panics on duplicate `method` + `pattern` to fail fast at startup.
    pub fn add_route(&mut self, method: &str, pattern: &str, handler: H) {
        let segments = split_path(pattern)
            .into_iter()
            .map(|seg| {
                if let Some(name) = seg.strip_prefix(':') {
                    Segment::Param(String::from(name))
                } else if let Some(name) = seg.strip_prefix('*') {
                    Segment::Wildcard(String::from(name))
                } else {
                    Segment::Exact(String::from(seg))
                }
            })
            .collect::<Vec<_>>();
        let upper = method.to_ascii_uppercase();
        assert!(
            !self
                .routes
                .iter()
                .any(|entry| entry.method == upper && segments_conflict(&entry.segments, &segments)),
            "duplicate route: {upper} {pattern}"
        );
        self.routes.push(RouteEntry {
            method: upper,
            segments,
            handler,
            policy: RoutePolicy::new(),
            trailing_slash: pattern.ends_with('/') && pattern.len() > 1,
        });
    }

 /// Registers a route with an explicit per-route [`RoutePolicy`].
    ///
    /// # Panics
    ///
    /// Panics on duplicate `method` + `pattern` to fail fast at startup.
    pub fn add_route_with_policy(&mut self, method: &str, pattern: &str, handler: H, policy: RoutePolicy) {
        let before = self.routes.len();
        self.add_route(method, pattern, handler);
        if let Some(entry) = self.routes.get_mut(before) {
            entry.policy = policy;
        }
    }

 /// Registers every route in `routes` under the group's prefix with its shared [`RoutePolicy`].
    ///
    /// Patterns are relative to the group. The prefix is idempotent: an empty
    /// prefix adds nothing, and a pattern already starting with the whole
    /// prefix is left unchanged.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_transport_rest::router::{RouteGroup, RoutePolicy, Router};
    ///
    /// let mut router = Router::new();
    /// let group = RouteGroup::new("/v1", RoutePolicy::new());
    /// router.register_group(&group, vec![("GET", "/users", 1)]);
    /// assert!(router.match_route("GET", "/v1/users").is_some());
    /// ```
    pub fn register_group(&mut self, group: &RouteGroup, routes: Vec<(&str, &str, H)>) {
        for (method, pattern, handler) in routes {
            let joined = join_group_prefix(&group.prefix, pattern);
            self.add_route_with_policy(method, &joined, handler, group.policy.clone());
        }
    }

 /// Matches `(method, path)` picking the highest-precedence route.
    pub fn match_route<'a>(&'a self, method: &str, path: &str) -> Option<RouteMatch<'a, H>> {
        self.match_route_checked(method, path).ok().flatten()
    }

    /// Matches `(method, path)` and surfaces malformed path-parameter encoding as an error.
    ///
    /// Captured `:param` values come percent-decoded; treat them as data, not as
    /// trusted path segments if they are later joined into filesystem paths.
    ///
    /// # Errors
    ///
    /// Returns [`RestError::BadRequest`] on malformed percent escapes or non-UTF-8 captures.
    pub fn match_route_checked<'a>(&'a self, method: &str, path: &str) -> Result<Option<RouteMatch<'a, H>>, RestError> {
        let upper = method.to_ascii_uppercase();
        let req_segs = split_path(path);
        let mut best: Option<(segments::RouteScore, RouteMatch<'a, H>)> = None;

        for entry in &self.routes {
            if entry.method != upper {
                continue;
            }
            if let Some((score, params)) = match_segments(&entry.segments, &req_segs)? {
                let replace = match &best {
                    None => true,
                    Some((best_score, _)) => &score > best_score,
                };
                if replace {
                    best = Some((
                        score,
                        RouteMatch {
                            handler: &entry.handler,
                            params,
                            policy: &entry.policy,
                        },
                    ));
                }
            }
        }
        Ok(best.map(|(_, m)| m))
    }

    /// Resolves a request without running its handler; `OPTIONS` is never a 405.
    ///
    /// A malformed encoding in a structurally matching pattern yields
    /// [`RouteResolution::BadRequest`] before any method or `Allow` decision.
    #[must_use]
    pub fn resolve(&self, method: &str, path: &str) -> RouteResolution {
        let upper = method.to_ascii_uppercase();
        let req_segs = split_path(path);
        for entry in &self.routes {
            if match_segments(&entry.segments, &req_segs).is_err() {
                return RouteResolution::BadRequest;
            }
        }
        if upper != "OPTIONS"
            && let Some(location) = self.trailing_slash_target(&upper, path)
        {
            return RouteResolution::TrailingSlashRedirect { location };
        }
        if self.match_route_checked(&upper, path).ok().flatten().is_some() {
            return RouteResolution::Matched;
        }
        if upper == "HEAD" && self.match_route_checked("GET", path).ok().flatten().is_some() {
            return RouteResolution::HeadFallback;
        }
        let allow = self.allow_for(path);
        if upper != "OPTIONS" && !allow.is_empty() {
            return RouteResolution::MethodNotAllowed { allow };
        }
        RouteResolution::NotFound
    }

    /// Returns the sorted `Allow` value for `path`, deriving `HEAD` from `GET`.
    #[must_use]
    pub fn allow_for(&self, path: &str) -> String {
        let req = split_path(path);
        let mut methods = BTreeSet::new();
        for entry in &self.routes {
            if match_segments(&entry.segments, &req).ok().flatten().is_some() {
                methods.insert(entry.method.as_str());
            }
        }
        if methods.contains("GET") {
            methods.insert("HEAD");
        }
        methods.into_iter().collect::<Vec<_>>().join(", ")
    }

    /// Canonical target when only the trailing slash differs from an opt-in route.
    #[must_use]
    pub fn trailing_slash_target(&self, method: &str, path: &str) -> Option<String> {
        let (bare, query) = path.split_once('?').unwrap_or((path, ""));
        if bare == "/" || bare.is_empty() {
            return None;
        }
        let upper = method.to_ascii_uppercase();
        if upper == "OPTIONS" {
            return None;
        }
        let flipped = if bare.ends_with('/') {
            let stripped = bare.trim_end_matches('/');
            if stripped.is_empty() { return None; }
            String::from(stripped)
        } else {
            format!("{bare}/")
        };
        let incoming_slash = bare.ends_with('/') && bare.len() > 1;
        for entry in &self.routes {
            if !entry.policy.trailing_slash_redirect || entry.trailing_slash == incoming_slash {
                continue;
            }
            let allowed = entry.method == upper || (upper == "HEAD" && entry.method == "GET");
            if allowed && self.match_route_checked(entry.method.as_str(), &flipped).ok().flatten().is_some() {
                if query.is_empty() {
                    return Some(flipped);
                }
                if query_is_safe(query) {
                    return Some(format!("{flipped}?{query}"));
                }
                return Some(flipped);
            }
        }
        None
    }
}

/// Enforces strict `Content-Type` without MIME sniffing (`415` on mismatch).
///
/// # Errors
///
/// Returns [`RestError::UnsupportedMediaType`] if `content_type` does not match `expected_mime`.
pub fn require_content_type(content_type: Option<&str>, expected_mime: &str) -> Result<(), RestError> {
    let raw = content_type.ok_or(RestError::UnsupportedMediaType)?;
    let mime = raw.split(';').next().unwrap_or("").trim();
    if mime.eq_ignore_ascii_case(expected_mime) {
        Ok(())
    } else {
        Err(RestError::UnsupportedMediaType)
    }
}

/// `Accept` negotiation and bounded range parsing helpers.
#[path = "router_negotiation.rs"]
pub mod negotiation;

pub use self::negotiation::{negotiate_accept, parse_ranges_bounded};
pub use crate::preconditions::{
    apply_rate_limit, build_pagination_link, check_header_block_limits, check_max_response_bytes,
    etag_matches, https_redirect_location, if_match_precondition, if_range_applies,
    sanitize_csv_cell,
};

#[cfg(test)]
mod tests {
    #[test]
    #[should_panic(expected = "duplicate route")]
    fn duplicate_route_fails_fast_at_startup() {
        let mut router = super::Router::new();
        router.add_route("GET", "/files/:id", "one");
        router.add_route("GET", "/files/:id", "two");
    }

    #[test]
    fn trailing_slash_redirect_is_opt_in_and_preserves_query() {
        let mut router = super::Router::new();
        router.add_route_with_policy("GET", "/orders", "orders", super::RoutePolicy::new().with_trailing_slash_redirect());
        assert_eq!(
            router.resolve("GET", "/orders/"),
            super::RouteResolution::TrailingSlashRedirect { location: String::from("/orders") },
            "slash form redirects to canonical without slash"
        );
        assert_eq!(
            router.resolve("GET", "/orders/?page=2"),
            super::RouteResolution::TrailingSlashRedirect { location: String::from("/orders?page=2") },
            "safe query is preserved"
        );
        assert_eq!(router.resolve("GET", "/orders"), super::RouteResolution::Matched, "canonical form still matches");
        assert_eq!(router.resolve("GET", "/"), super::RouteResolution::NotFound, "root never redirects");

        let mut plain = super::Router::new();
        plain.add_route("GET", "/orders", "orders");
        assert_eq!(plain.resolve("GET", "/orders/"), super::RouteResolution::Matched, "without opt-in the collapsed match is preserved");
        assert_eq!(
            router.resolve("GET", "/orders//"),
            super::RouteResolution::TrailingSlashRedirect { location: String::from("/orders") },
            "multiple trailing slashes collapse to the canonical target in one hop"
        );
        assert_eq!(
            router.resolve("GET", "/orders/?page=2&page=3"),
            super::RouteResolution::TrailingSlashRedirect { location: String::from("/orders") },
            "unsafe duplicate query is dropped, never forwarded"
        );

        let mut posting = super::Router::new();
        posting.add_route_with_policy("POST", "/submit", "submit", super::RoutePolicy::new().with_trailing_slash_redirect());
        assert_eq!(
            posting.resolve("POST", "/submit/"),
            super::RouteResolution::TrailingSlashRedirect { location: String::from("/submit") },
            "307 preserves the POST method on redirect"
        );
        assert_eq!(posting.resolve("POST", "/submit"), super::RouteResolution::Matched, "canonical POST still matches");

        assert_eq!(router.trailing_slash_target("OPTIONS", "/orders/"), None, "OPTIONS never redirects");
        let mut options_router = super::Router::new();
        options_router.add_route_with_policy("OPTIONS", "/opts", "opts", super::RoutePolicy::new().with_trailing_slash_redirect());
        assert_eq!(options_router.trailing_slash_target("OPTIONS", "/opts/"), None, "even an opt-in OPTIONS route never redirects");
        assert_ne!(options_router.resolve("OPTIONS", "/opts/"), super::RouteResolution::TrailingSlashRedirect { location: String::from("/opts") }, "resolve never redirects OPTIONS");
    }
    #[test]
    fn precedence_is_per_segment_not_aggregate() {
        let mut router = super::Router::new();
        router.add_route("GET", "/:x/b/c", "param-first");
        router.add_route("GET", "/a/:y/:z", "exact-first");
        let matched = router.match_route("GET", "/a/b/c").expect("a route matches");
        assert_eq!(*matched.handler, "exact-first", "exact first segment beats two later exacts");
        assert_eq!(matched.params.get("y").map(String::as_str), Some("b"), "winner params captured");
    }

    #[test]
    fn options_only_route_resolves_matched_and_advertises_options() {
        let mut router = super::Router::new();
        router.add_route("OPTIONS", "/opts", "opts-handler");
        assert_eq!(router.resolve("OPTIONS", "/opts"), super::RouteResolution::Matched, "own OPTIONS route matches");
        assert_eq!(
            router.resolve("POST", "/opts"),
            super::RouteResolution::MethodNotAllowed { allow: String::from("OPTIONS") },
            "only-OPTIONS path advertises OPTIONS in Allow"
        );
    }

    #[test]
    fn wildcard_captures_are_percent_decoded_strictly() {
        let mut router = super::Router::new();
        router.add_route("GET", "/files/*rest", "files");
        let matched = router.match_route("GET", "/files/a%20b/c%3Fd").expect("wildcard matches");
        assert_eq!(matched.params.get("rest").map(String::as_str), Some("a b/c?d"), "wildcard segments decoded");
        assert!(router.match_route_checked("GET", "/files/%ZZ").is_err(), "invalid escape in wildcard rejects");
    }

}
