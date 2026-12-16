//! Radix/segment router (`exact >:param > *rest`) with OWASP path extractors.
//!
//! Preconditions and egress guards live in `preconditions` and are re-exported
//! here so existing `router::` paths keep resolving.

use std::collections::{BTreeMap, BTreeSet};

use orion_contracts::{Constraint, DecodedStr, MaxBytes, Uuid};

use crate::error::RestError;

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
}

impl RoutePolicy {
 /// Creates an empty per-route policy (pipeline defaults apply).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_bytes: None,
            group: None,
        }
    }

 /// Overrides the request body cap for the route.
    #[must_use]
    pub fn with_max_bytes(mut self, max_bytes: u64) -> Self {
        self.max_bytes = Some(max_bytes);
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

#[derive(Debug, Clone, PartialEq, Eq)]
enum Segment {
    Exact(String),
    Param(String),
    Wildcard(String),
}

#[derive(Debug, Clone)]
struct RouteEntry<H> {
    method: String,
    segments: Vec<Segment>,
    handler: H,
    policy: RoutePolicy,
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
        let upper = method.to_ascii_uppercase();
        let req_segs = split_path(path);
        let mut best: Option<((u64, usize), RouteMatch<'a, H>)> = None;

        for entry in &self.routes {
            if entry.method != upper {
                continue;
            }
            if let Some((score, params)) = match_segments(&entry.segments, &req_segs) {
                let replace = match best {
                    None => true,
                    Some((best_score, _)) => score > best_score,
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
        best.map(|(_, m)| m)
    }

    /// Resolves a request without running its handler; `OPTIONS` is never a 405.
    #[must_use]
    pub fn resolve(&self, method: &str, path: &str) -> RouteResolution {
        let upper = method.to_ascii_uppercase();
        if upper != "OPTIONS" && self.match_route(&upper, path).is_some() {
            return RouteResolution::Matched;
        }
        if upper == "HEAD" && self.match_route("GET", path).is_some() {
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
            if entry.method != "OPTIONS" && match_segments(&entry.segments, &req).is_some() {
                methods.insert(entry.method.as_str());
            }
        }
        if methods.contains("GET") {
            methods.insert("HEAD");
        }
        methods.into_iter().collect::<Vec<_>>().join(", ")
    }
}

fn segments_conflict(existing: &[Segment], candidate: &[Segment]) -> bool {
    existing.len() == candidate.len()
        && existing.iter().zip(candidate.iter()).all(|(a, b)| match (a, b) {
            (Segment::Exact(x), Segment::Exact(y)) => x == y,
            (Segment::Param(_), Segment::Param(_))
            | (Segment::Wildcard(_), Segment::Wildcard(_)) => true,
            _ => false,
        })
}

fn split_path(path: &str) -> Vec<&str> {
    path.trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect()
}

fn match_segments(
    pattern: &[Segment],
    req: &[&str],
) -> Option<((u64, usize), BTreeMap<String, String>)> {
    let mut params = BTreeMap::new();
    let mut exact_count = 0_u64;
    let mut param_count = 0_u64;

    for (idx, seg) in pattern.iter().enumerate() {
        match seg {
            Segment::Wildcard(name) => {
                let rest = req[idx..].join("/");
                params.insert(name.clone(), rest);
                return Some(((exact_count * 1_000 + param_count, idx), params));
            }
            Segment::Exact(lit) => {
                if req.get(idx) != Some(&lit.as_str()) {
                    return None;
                }
                exact_count += 1;
            }
            Segment::Param(name) => {
                let val = req.get(idx)?;
                params.insert(name.clone(), String::from(*val));
                param_count += 1;
            }
        }
    }
    if pattern.len() != req.len() {
        return None;
    }
    Some(((exact_count * 1_000_000 + param_count * 1_000, pattern.len()), params))
}

/// Validates a path parameter via `ValueTransformer` (`Uuid`, `i64`, or `DecodedStr`), returning `400` on failure.
///
/// # Errors
///
/// Returns [`RestError::BadRequest`] if the parameter violates the expected type.
pub fn parse_uuid_param(raw: &str) -> Result<Uuid, RestError> {
    Uuid::parse_str(raw).map_err(|_e| RestError::BadRequest("invalid uuid path parameter"))
}

/// Validates a string path/query parameter against [`Constraint`]s (`400` on failure).
///
/// # Errors
///
/// Returns [`RestError::BadRequest`] if validation fails.
pub fn parse_constrained_param<'a>(
    raw: &'a str,
    max: MaxBytes,
    constraints: &[Constraint],
) -> Result<DecodedStr<'a>, RestError> {
    DecodedStr::parse(raw, max, constraints)
        .map_err(|_e| RestError::BadRequest("invalid parameter format"))
}

/// Parses query string strictly rejecting HTTP Parameter Pollution (duplicate keys -> `400`).
///
/// Keys are not folded here: `ids[]` stays distinct from `ids`
/// (folding is [`parse_form_urlencoded`]'s contract).
///
/// # Errors
///
/// Returns [`RestError::BadRequest`] on duplicate query keys.
pub fn parse_query_strict(query: &str) -> Result<BTreeMap<String, String>, RestError> {
    let mut map = BTreeMap::new();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (raw_key, raw_value) = pair.split_once('=').unwrap_or((pair, ""));
        let key = decode_component(raw_key).map_err(|_err| RestError::BadRequest("invalid query parameter"))?;
        let value = decode_component(raw_value).map_err(|_err| RestError::BadRequest("invalid query parameter"))?;
        if map.insert(key, value).is_some() {
            return Err(RestError::BadRequest("duplicate query parameter rejected"));
        }
    }
    Ok(map)
}

/// Policy for repeated keys in `application/x-www-form-urlencoded` payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DuplicateParamPolicy {
 /// Reject any repeated key (`400`) to prevent HPP.
    Reject,
 /// Collect repeated values only where the caller explicitly opted in.
    Collect,
}

/// Maximum total values accepted by [`parse_form_urlencoded`] per body.
pub const MAX_FORM_VALUES: usize = 2048;

/// Parses `application/x-www-form-urlencoded` with explicit HPP policy.
///
/// Keys ending in `[]` fold onto their base key, so repeated array
/// notation collects under one entry (and counts as duplicates under
/// the strict policy). The total number of values is capped at
/// [`MAX_FORM_VALUES`]. This folding is form-only; strict query
/// parsing keeps every key distinct.
///
/// # Errors
///
/// Returns [`RestError::BadRequest`] on duplicate keys under [`DuplicateParamPolicy::Reject`],
/// on malformed percent escapes, on an empty key (including an empty
/// array base), or when the value cap is exceeded. Checks run in
/// order: empty key, value decode, value cap, then duplicates; the
/// cap counts values, not bytes.
pub fn parse_form_urlencoded(
    input: &str,
    policy: DuplicateParamPolicy,
) -> Result<BTreeMap<String, Vec<String>>, RestError> {
    let mut values: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut total = 0_usize;
    for pair in input.split('&').filter(|part| !part.is_empty()) {
        let (key, raw) = pair.split_once('=').unwrap_or((pair, ""));
        let key = decode_component(key)?;
        let key = key.strip_suffix("[]").unwrap_or(key.as_str());
        if key.is_empty() {
            return Err(RestError::BadRequest("invalid form parameter"));
        }
        let value = decode_component(raw)?;
        total += 1;
        if total > MAX_FORM_VALUES {
            return Err(RestError::BadRequest("too many form parameters"));
        }
        let entry = values.entry(key.to_owned()).or_default();
        if !entry.is_empty() && policy == DuplicateParamPolicy::Reject {
            return Err(RestError::BadRequest("duplicate form parameter rejected"));
        }
        entry.push(value);
    }
    Ok(values)
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode_component(raw: &str) -> Result<String, RestError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' => {
                if index + 2 >= bytes.len() {
                    return Err(RestError::BadRequest("malformed percent escape"));
                }
                let high = hex_digit(bytes[index + 1])
                    .ok_or(RestError::BadRequest("malformed percent escape"))?;
                let low = hex_digit(bytes[index + 2])
                    .ok_or(RestError::BadRequest("malformed percent escape"))?;
                out.push(high * 16 + low);
                index += 3;
            }
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_e| RestError::BadRequest("invalid utf-8 parameter"))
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
}
