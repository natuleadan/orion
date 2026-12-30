//! Radix/segment router (`exact >:param > *rest`) with OWASP path extractors.
//!
//! Preconditions and egress guards live in `preconditions` and are re-exported
//! here so existing `router::` paths keep resolving.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::error::RestError;
use crate::extract::query_is_safe;

mod conflict;
pub use conflict::{RouteConflict, RouteConflictKind, RouteConflictPolicy};
mod route_constraint;
pub use route_constraint::{ConstraintContext, HeaderConstraint, HostConstraint, RouteConstraint, VersionConstraint};
mod group;
mod index;
mod url_build;
mod pattern;
pub use pattern::{ConstraintPredicate, ConstraintRegistry, SimpleConstraintFn, WithArgsConstraintFn};
mod scan;
mod segments;
use index::RouteIndex;
use pattern::{MatchOptions, Segment, parse_pattern_expansions, split_path};

pub use group::GroupRegistrar;
pub use url_build::build_route_url;
use segments::{materialize_params, segments_conflict};
pub use segments::{DuplicateParamPolicy, MAX_FORM_VALUES, parse_constrained_param, parse_form_urlencoded, parse_query_strict, parse_query_strict_with_policy, parse_form_urlencoded_with_limit, parse_uuid_param};

/// Route match with extracted path parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteMatch<'a, H> {
 /// Matched handler value.
    pub handler: &'a H,
 /// Extracted `:param` and `*rest` captures.
    pub params: BTreeMap<String, String>,
 /// Policy attached to the matched route.
    pub policy: &'a RoutePolicy,
 /// Registered pattern that matched (borrowed from the route entry).
    pub pattern: &'a str,
 /// Declared route name, when the route was registered with one.
    pub name: Option<&'a str>,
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
    name: Option<String>,
    pattern: String,
}

/// Deterministic REST router enforcing exact precedence: `exact >:param > *rest`.
#[derive(Clone, Default)]
pub struct Router<H> {
    routes: Vec<RouteEntry<H>>,
    index: RouteIndex,
    trailing_optins: Vec<usize>,
    constraints: Arc<ConstraintRegistry>,
    case_insensitive: bool,
}

impl<H> core::fmt::Debug for Router<H> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("Router")
            .field("routes", &self.routes.len())
            .field("case_insensitive", &self.case_insensitive)
            .finish_non_exhaustive()
    }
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
        Self {
            routes: Vec::new(),
            index: RouteIndex::default(),
            trailing_optins: Vec::new(),
            constraints: Arc::new(BTreeMap::new()),
            case_insensitive: false,
        }
    }

    /// Creates an empty [`Router`] carrying a fixed constraint table.
    /// Registered predicates win over built-ins; the table is fixed at
    /// construction (there is no runtime registration).
    pub fn with_constraints(constraints: ConstraintRegistry) -> Self {
        Self {
            routes: Vec::new(),
            index: RouteIndex::default(),
            trailing_optins: Vec::new(),
            constraints: Arc::new(constraints),
            case_insensitive: false,
        }
    }

}

impl<H: Clone> Router<H> {
 /// Registers a route for `method` and `pattern` (e.g. `"/users/:id"` or `"/files/*rest"`).
    ///
    /// Pattern syntax: `:name` captures one segment, `*name` captures the
    /// remaining tail (possibly empty), `**name` requires at least one tail
    /// segment, `:name~` makes a whole segment optional, mixed segments may
    /// embed captures (`"file-:name.:ext"`), and `:name{constraint}` applies
    /// a named predicate (built-ins: `integer`, `unsigned`, `boolean`, `uuid`,
    /// `decimal`, `letters`, `alphanumeric`, `hexadecimal`; custom ones via
    /// [`Self::with_constraints`]). Combined specs join with `&`.
    /// A failed constraint makes the route not match.
    ///
    /// # Panics
    ///
    /// Panics on duplicate `method` + expanded `pattern`, on an unknown
    /// constraint name, or on more than six optional segments.
    pub fn add_route(&mut self, method: &str, pattern: &str, handler: H) {
        self.register_expansions(method, pattern, handler, &RoutePolicy::new(), None);
    }

 /// Registers a route with an explicit per-route [`RoutePolicy`].
    ///
    /// # Panics
    ///
    /// Panics under the same conditions as [`Self::add_route`].
    #[expect(clippy::needless_pass_by_value, reason = "owned policy is the registration builder style")]
    pub fn add_route_with_policy(&mut self, method: &str, pattern: &str, handler: H, policy: RoutePolicy) {
        self.register_expansions(method, pattern, handler, &policy, None);
    }

 /// Registers a route under a stable `name` for [`Self::url_for`] generation.
    ///
    /// # Panics
    ///
    /// Panics under the same conditions as [`Self::add_route`].
    pub fn add_route_named(&mut self, method: &str, pattern: &str, name: &str, handler: H) {
        self.register_expansions(method, pattern, handler, &RoutePolicy::new(), Some(name));
    }

 /// Registers a named route with an explicit [`RoutePolicy`].
    ///
    /// # Panics
    ///
    /// Panics under the same conditions as [`Self::add_route`].
    #[expect(clippy::needless_pass_by_value, reason = "owned policy is the registration builder style")]
    pub fn add_route_named_with_policy(&mut self, method: &str, pattern: &str, name: &str, handler: H, policy: RoutePolicy) {
        self.register_expansions(method, pattern, handler, &policy, Some(name));
    }

    fn register_expansions(&mut self, method: &str, pattern: &str, handler: H, policy: &RoutePolicy, name: Option<&str>) {
        if let Some(name) = name {
            assert!(
                !self.routes.iter().any(|entry| entry.name.as_deref() == Some(name)),
                "duplicate route name: {name}"
            );
        }
        let expansions = parse_pattern_expansions(pattern, &self.constraints);
        let upper = method.to_ascii_uppercase();
        let options = MatchOptions { insensitive: self.case_insensitive, constraints: &self.constraints };
        let mut prepared: Vec<(usize, RouteEntry<H>, Option<String>)> = Vec::with_capacity(expansions.len());
        for segments in expansions {
            assert!(
                !self.routes.iter().any(|entry| entry.method == upper && segments_conflict(&entry.segments, &segments, &options)),
                "duplicate route: {upper} {pattern}"
            );
            let first_exact = match segments.first() {
                Some(Segment::Exact(lit)) if lit.is_ascii() && !lit.contains('%') => {
                    Some(if self.case_insensitive { lit.to_ascii_lowercase() } else { lit.clone() })
                }
                _ => None,
            };
            prepared.push((
                self.routes.len() + prepared.len(),
                RouteEntry {
                    method: upper.clone(),
                    segments,
                    handler: handler.clone(),
                    policy: policy.clone(),
                    trailing_slash: pattern.ends_with('/') && pattern.len() > 1,
                    name: name.map(String::from),
                    pattern: String::from(pattern),
                },
                first_exact,
            ));
        }
        let opt_in = policy.trailing_slash_redirect;
        for (idx, entry, first_exact) in prepared {
            let static_key = index::exact_static_key(&entry.segments).map(|mut key| {
                if self.case_insensitive { key.make_ascii_lowercase(); }
                key
            });
            self.routes.push(entry);
            if opt_in { self.trailing_optins.push(idx); }
            self.index.insert(idx, &upper, first_exact.as_deref());
            if let Some(key) = static_key { self.index.insert_static_exact(idx, &upper, key); }
        }
    }

 /// Opens a nested group registrar rooted at `prefix` with a shared `policy`.
    #[must_use]
    pub fn group(&mut self, prefix: &str, policy: RoutePolicy) -> GroupRegistrar<'_, H> {
        GroupRegistrar { router: self, prefix: join_group_prefix("", prefix), policy }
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

}

impl<H> Router<H> {
    fn lookup_static_exact(&self, upper_method: &str, path: &str) -> Option<usize> {
        if path.contains('?') || path.contains('%') || path.contains("//") { return None; }
        let trimmed = path.trim_matches('/');
        if self.case_insensitive && trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
            return self.index.exact_static(upper_method, &trimmed.to_ascii_lowercase());
        }
        self.index.exact_static(upper_method, trimmed)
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
        if let Some(idx) = self.lookup_static_exact(&upper, path) {
            let entry = &self.routes[idx];
            return Ok(Some(RouteMatch { handler: &entry.handler, params: BTreeMap::new(), policy: &entry.policy, pattern: &entry.pattern, name: entry.name.as_deref() }));
        }
        let req_segs = split_path(path);
        let Some(idx) = scan::scan_method(&self.routes, &self.index, &upper, &req_segs, &MatchOptions { insensitive: self.case_insensitive, constraints: &self.constraints })? else {
            return Ok(None);
        };
        let entry = &self.routes[idx];
        Ok(Some(RouteMatch {
            handler: &entry.handler,
            params: materialize_params(
                &entry.segments,
                &req_segs,
                &MatchOptions { insensitive: self.case_insensitive, constraints: &self.constraints },
            )?,
            policy: &entry.policy,
            pattern: &entry.pattern,
            name: entry.name.as_deref(),
        }))
    }

    /// Resolves a request without running its handler; `OPTIONS` is never a 405.
    ///
    /// A malformed encoding in a structurally matching pattern yields
    /// [`RouteResolution::BadRequest`] before any method or `Allow` decision.
    #[must_use]
    pub fn resolve(&self, method: &str, path: &str) -> RouteResolution {
        let upper = method.to_ascii_uppercase();
        let req_segs = split_path(path);
        let scan = scan::scan_resolve(&self.routes, &self.index, &upper, &req_segs, &MatchOptions { insensitive: self.case_insensitive, constraints: &self.constraints });
        if scan.decode_error {
            return RouteResolution::BadRequest;
        }
        if upper != "OPTIONS"
            && let Some(location) = self.trailing_slash_target(&upper, path)
        {
            return RouteResolution::TrailingSlashRedirect { location };
        }
        if scan.matched {
            return RouteResolution::Matched;
        }
        if upper == "HEAD" && scan.head_fallback {
            return RouteResolution::HeadFallback;
        }
        if upper != "OPTIONS" && !scan.allow.is_empty() {
            return RouteResolution::MethodNotAllowed {
                allow: scan::format_allow(&scan.allow),
            };
        }
        RouteResolution::NotFound
    }

    /// Returns whether resolution finds any route (matched, HEAD
    /// fallback, method mismatch, trailing-slash redirect, or
    /// malformed match) for `(method, path)`.
    #[must_use]
    pub fn route_matches(&self, method: &str, path: &str) -> bool {
        self.resolve(method, path) != RouteResolution::NotFound
    }

    /// Returns the sorted `Allow` value for `path`, deriving `HEAD` from `GET`.
    #[must_use]
    pub fn allow_for(&self, path: &str) -> String {
        let req = split_path(path);
        let scan = scan::scan_resolve(&self.routes, &self.index, "", &req, &MatchOptions { insensitive: self.case_insensitive, constraints: &self.constraints });
        scan::format_allow(&scan.allow)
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
        for &idx in &self.trailing_optins {
            let entry = &self.routes[idx];
            if entry.trailing_slash == incoming_slash {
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
    apply_rate_limit, build_pagination_link, check_header_block_limits, check_max_response_bytes, pagination_link_header,
    etag_matches, https_redirect_location, if_match_precondition, if_range_applies,
    sanitize_csv_cell,
};

#[cfg(test)]
#[path = "router/router_tests.rs"]
mod tests;
