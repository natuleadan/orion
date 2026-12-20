//! Canonical redirect responses and safe declarative redirect destinations.

use std::collections::BTreeMap;

use crate::error::RestError;
use crate::extract::query_is_safe;
use crate::http_types::{HttpRequest, HttpResponse};
use crate::method::HttpMethod;
#[path = "redirect_match.rs"]
pub(crate) mod redirect_match;
use crate::pipeline::{HttpPipeline, PipelinePolicy};
use crate::router::{
    RouteMatch, RoutePolicy, RouteResolution, Router, https_redirect_location,
};

const METHOD_NOT_ALLOWED_BODY: &str = r#"{"type":"about:blank","title":"Method Not Allowed","status":405,"detail":"method not allowed"}"#;

/// Builds the canonical HTTP-to-HTTPS redirect once for every transport layer.
#[must_use]
pub fn https_redirect_response(
    host: &str,
    path_and_query: &str,
) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let target = https_redirect_location(host, path_and_query);
    (
        308,
        vec![
            (String::from("Location"), target),
            (
                String::from("Strict-Transport-Security"),
                String::from("max-age=31536000"),
            ),
            (String::from("Cache-Control"), String::from("no-store")),
        ],
        Vec::new(),
    )
}

/// Handles a request through [`HttpPipeline::handle`] with `HEAD`→`GET` fallback.
///
/// A disallowed method yields `405` with a deterministic `Allow` header.
/// `OPTIONS` is passed through so facade CORS preflight stays authoritative.
#[must_use]
pub fn handle_with_method_fallback(
    pipeline: &mut HttpPipeline,
    request: &HttpRequest,
    router: &Router<Vec<u8>>,
) -> HttpResponse {
    match router.resolve(request.method().as_str(), request.path()) {
        RouteResolution::HeadFallback => {
            let get = HttpRequest::new(
                HttpMethod::Get,
                request.path(),
                request.query(),
                request.headers(),
                request.body(),
                request.now_ms,
            );
            let mut response = pipeline.handle(&get);
            response.body = Vec::new();
            response
        }
        RouteResolution::TrailingSlashRedirect { location } => {
            let mut response = HttpResponse::new(307);
            response.push_header("Location", &location);
            response.push_header("Cache-Control", "no-store");
            response
        }
        RouteResolution::MethodNotAllowed { allow } => {
            let mut response = HttpResponse::new(405);
            response.push_header("Allow", &allow);
            response.push_header("Content-Type", "application/problem+json");
            response.push_header("Cache-Control", "no-store");
            response.body = METHOD_NOT_ALLOWED_BODY.as_bytes().to_vec();
            response
        }
        RouteResolution::Matched | RouteResolution::NotFound | RouteResolution::BadRequest => pipeline.handle(request),
    }
}

/// Returns `true` when `method` is safe to follow with a declarative redirect.
#[must_use]
pub fn redirect_method_allowed(method: &str) -> bool {
    matches!(method, "GET" | "HEAD")
}

fn host_without_port(value: &str) -> String {
    let lower = value.to_ascii_lowercase();
    match lower.rsplit_once(':') {
        Some((host, port)) if port.bytes().all(|byte| byte.is_ascii_digit()) => String::from(host),
        _ => lower,
    }
}

/// Resolves a safe return target from a `Referer`, accepting same-origin only.
///
/// Missing, control-bearing, userinfo, or cross-origin referrers yield [`None`],
/// so callers fall back to a fixed destination instead of an open redirect.
#[must_use]
pub fn referer_return_target(referer: Option<&str>, host: &str) -> Option<String> {
    let raw = referer?;
    if raw.is_empty() || raw.bytes().any(|byte| byte.is_ascii_control()) {
        return None;
    }
    let (scheme, rest) = raw.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let (authority, path_and_query) = rest.split_once('/').map_or((rest, ""), |(a, p)| (a, p));
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let expected = host_without_port(host.trim());
    if expected.is_empty() || host_without_port(authority) != expected {
        return None;
    }
    let target = format!("/{path_and_query}");
    if target.starts_with("//") || target.contains('#') {
        return None;
    }
    let query = target.split_once('?').map_or("", |(_, query)| query);
    if !query_is_safe(query) {
        return None;
    }
    Some(target)
}

/// An [`HttpPipeline`] paired with the router used for method resolution.
///
/// # Examples
///
/// ```
/// use orion_transport_rest::{CachePolicy, HttpMethod, HttpRequest, PipelinePolicy, RedirectPolicy};
/// use orion_transport_rest::redirect::MethodAwarePipeline;
///
/// let mut app = MethodAwarePipeline::new(
///     PipelinePolicy::new().with_posture(RedirectPolicy::None, CachePolicy::Public),
/// );
/// app.add_route("GET", "/health", b"ok".to_vec());
/// let head = HttpRequest::new(
///     HttpMethod::Head,
///     "/health",
///     "",
///     &[(String::from("host"), String::from("api.example.test"))],
///     b"",
///     0,
/// );
/// let response = app.handle(&head);
/// assert_eq!(response.status(), 200);
/// assert_eq!(response.body().len(), 0);
/// ```
#[derive(Debug, Clone)]
pub struct MethodAwarePipeline {
    pipeline: HttpPipeline,
    router: Router<Vec<u8>>,
}

impl MethodAwarePipeline {
    /// Creates a pipeline and resolver sharing one strict guard policy.
    #[must_use]
    pub fn new(policy: PipelinePolicy) -> Self {
        Self {
            pipeline: HttpPipeline::new(policy),
            router: Router::new(),
        }
    }

    /// Registers a route on both the pipeline and the method resolver.
    pub fn add_route(&mut self, method: &str, pattern: &str, body: Vec<u8>) {
        self.pipeline.add_route(method, pattern, body.clone());
        self.router.add_route(method, pattern, body);
    }

    /// Dispatches with `HEAD`→`GET` fallback and `405 Allow` support.
    #[must_use]
    pub fn handle(&mut self, request: &HttpRequest) -> HttpResponse {
        handle_with_method_fallback(&mut self.pipeline, request, &self.router)
    }
}

/// Status of a declarative redirect rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RedirectStatus {
    /// `301 Moved Permanently`.
    MovedPermanently,
    /// `302 Found`.
    Found,
    /// `303 See Other`.
    SeeOther,
    /// `307 Temporary Redirect`.
    TemporaryRedirect,
    /// `308 Permanent Redirect`.
    PermanentRedirect,
}

impl RedirectStatus {
    /// Returns the numeric HTTP status code.
    #[must_use]
    pub const fn code(self) -> u16 {
        match self {
            Self::MovedPermanently => 301,
            Self::Found => 302,
            Self::SeeOther => 303,
            Self::TemporaryRedirect => 307,
            Self::PermanentRedirect => 308,
        }
    }
}

/// Policy controlling whether inbound query parameters are forwarded on redirect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum RedirectQueryPolicy {
    /// Drop inbound query parameters and emit the static rule target.
    #[default]
    Drop,
    /// Append validated inbound query parameters to the resolved target.
    Preserve,
}

/// A validated redirect destination, status, and optional method/query policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedirectRule {
    status: RedirectStatus,
    target: String,
    methods: Vec<String>,
    query_policy: RedirectQueryPolicy,
}

impl RedirectRule {
    /// Returns the configured redirect status.
    #[must_use]
    pub const fn status(&self) -> RedirectStatus {
        self.status
    }

    /// Returns the validated `Location` target.
    #[must_use]
    pub fn target(&self) -> &str {
        &self.target
    }
}

/// Declarative redirects supporting exact, `:param`, and `/*` wildcard patterns.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RedirectTable {
    rules: BTreeMap<String, RedirectRule>,
    patterns: Vec<(String, RedirectRule)>,
}

impl RedirectTable {
    /// Creates an empty redirect table.
    #[must_use]
    pub fn new() -> Self {
        Self {
            rules: BTreeMap::new(),
            patterns: Vec::new(),
        }
    }

    /// Registers a validated redirect from `source` to `target`.
    ///
    /// # Errors
    ///
    /// Returns [`RestError::BadRequest`] on an unsafe source, an open-redirect
    /// target, an insecure query, a fragment, or a duplicate source.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_transport_rest::redirect::{RedirectStatus, RedirectTable};
    /// let mut table = RedirectTable::new();
    /// table.insert("/old", RedirectStatus::MovedPermanently, "/new?next=1")?;
    /// assert_eq!(
    ///     table.rule_for("/old").map(|rule| rule.target()),
    ///     Some("/new?next=1")
    /// );
    /// # Ok::<(), orion_transport_rest::RestError>(())
    /// ```
    pub fn insert(
        &mut self,
        source: &str,
        status: RedirectStatus,
        target: &str,
    ) -> Result<(), RestError> {
        self.insert_rule(source, status, target, &[], RedirectQueryPolicy::Drop)
    }

    /// Registers a redirect rule with explicit allowed `methods` and [`RedirectQueryPolicy`].
    ///
    /// Supports exact paths (`/old`), `:param` segments (`/user/:id`), and trailing
    /// wildcard suffixes (`/old/*`).
    ///
    /// # Errors
    ///
    /// Returns [`RestError::BadRequest`] on an unsafe source, open-redirect target,
    /// insecure query, fragment, or duplicate source.
    pub fn insert_rule(
        &mut self,
        source: &str,
        status: RedirectStatus,
        target: &str,
        methods: &[&str],
        query_policy: RedirectQueryPolicy,
    ) -> Result<(), RestError> {
        if !source.starts_with('/')
            || source.contains('?')
            || source.contains('#')
            || source.chars().any(char::is_control)
        {
            return Err(RestError::BadRequest("unsafe redirect source"));
        }
        let checked = validate_redirect_target(target)?;
        let is_pattern = source.contains(':') || source.ends_with("/*");
        if !is_pattern {
            let exact_edges: Vec<(String, String)> = self
                .rules
                .iter()
                .map(|(from, rule)| (from.clone(), rule.target.clone()))
                .collect();
            if redirect_match::redirect_edge_creates_cycle(&exact_edges, source, checked) {
                return Err(RestError::BadRequest("redirect rule creates a cycle"));
            }
        }
        if self.rules.contains_key(source) || self.patterns.iter().any(|(s, _)| s == source) {
            return Err(RestError::BadRequest("duplicate redirect source"));
        }
        let rule = RedirectRule {
            status,
            target: String::from(checked),
            methods: methods.iter().map(|m| m.to_ascii_uppercase()).collect(),
            query_policy,
        };
        if is_pattern {
            self.patterns.push((String::from(source), rule));
        } else {
            let _previous = self.rules.insert(String::from(source), rule);
        }
        Ok(())
    }

    /// Returns the exact rule registered for `path`, if any.
    #[must_use]
    pub fn rule_for(&self, path: &str) -> Option<&RedirectRule> {
        self.rules.get(path)
    }

    /// Builds a redirect reply for `path` only when `method` is permitted by the rule.
    #[must_use]
    #[expect(clippy::type_complexity, reason = "same reply shape as response_for")]
    pub fn response_for_method(
        &self,
        path: &str,
        method: &str,
    ) -> Option<(u16, Vec<(String, String)>, Vec<u8>)> {
        let (clean_path, inbound_query) = path.split_once('?').unwrap_or((path, ""));
        let (rule, resolved) = self.resolve_rule(clean_path)?;
        let allowed = if rule.methods.is_empty() {
            redirect_method_allowed(method)
        } else {
            rule.methods.iter().any(|m| m.eq_ignore_ascii_case(method))
        };
        if !allowed {
            return None;
        }
        let location = append_query_if_preserved(&resolved, inbound_query, rule.query_policy);
        Some(build_redirect_reply(rule.status, location))
    }

    /// Builds a `(status, headers, body)` redirect reply for `path`.
    #[must_use]
    #[expect(clippy::type_complexity, reason = "same reply shape as https_redirect_response")]
    pub fn response_for(&self, path: &str) -> Option<(u16, Vec<(String, String)>, Vec<u8>)> {
        let (clean_path, inbound_query) = path.split_once('?').unwrap_or((path, ""));
        let (rule, resolved) = self.resolve_rule(clean_path)?;
        let location = append_query_if_preserved(&resolved, inbound_query, rule.query_policy);
        Some(build_redirect_reply(rule.status, location))
    }

    fn resolve_rule(&self, clean_path: &str) -> Option<(&RedirectRule, String)> {
        if let Some(exact) = self.rules.get(clean_path) {
            return Some((exact, exact.target.clone()));
        }
        let mut best: Option<(&RedirectRule, String, usize)> = None;
        for (pattern, rule) in &self.patterns {
            if let Some(resolved) = redirect_match::match_redirect_pattern(pattern, clean_path, &rule.target) {
                let longer = best.as_ref().is_none_or(|(_, _, len)| pattern.len() > *len);
                if longer {
                    best = Some((rule, resolved, pattern.len()));
                }
            }
        }
        let (rule, resolved, _) = best?;
        let checked = validate_redirect_target(&resolved).ok()?;
        Some((rule, String::from(checked)))
    }
}

pub use redirect_match::validate_redirect_target;

fn build_redirect_reply(status: RedirectStatus, location: String) -> (u16, Vec<(String, String)>, Vec<u8>) {
    (
        status.code(),
        vec![
            (String::from("Location"), location),
            (String::from("Cache-Control"), String::from("no-store")),
        ],
        Vec::new(),
    )
}

fn append_query_if_preserved(base_target: &str, inbound_query: &str, policy: RedirectQueryPolicy) -> String {
    if policy == RedirectQueryPolicy::Preserve && !inbound_query.is_empty() && query_is_safe(inbound_query) {
        let sep = if base_target.contains('?') { '&' } else { '?' };
        return format!("{base_target}{sep}{inbound_query}");
    }
    String::from(base_target)
}

/// Collapses duplicate and trailing slashes so SPA fallbacks cannot loop.
#[must_use]
pub fn normalize_spa_path(path: &str) -> String {
    let segments: Vec<&str> = path.split('/').filter(|segment| !segment.is_empty()).collect();
    if segments.is_empty() {
        return String::from("/");
    }
    format!("/{}", segments.join("/"))
}

/// Reports whether a canonical path belongs to the API namespace.
#[must_use]
pub fn is_api_path(path: &str) -> bool {
    let trimmed = path.trim_start_matches('/');
    trimmed == "api" || trimmed.starts_with("api/")
}

/// Selects an API route before the SPA fallback, withholding fallback on API misses.
///
/// # Examples
///
/// ```
/// use orion_transport_rest::redirect::api_first_match;
/// use orion_transport_rest::router::{RoutePolicy, Router};
///
/// let mut router = Router::new();
/// router.add_route("GET", "/api/health", "api");
/// let fallback = "spa";
/// let policy = RoutePolicy::new();
/// assert_eq!(
///     api_first_match(&router, "GET", "/api/health", &fallback, &policy).map(|m| *m.handler),
///     Some("api")
/// );
/// assert!(api_first_match(&router, "GET", "/api/missing", &fallback, &policy).is_none());
/// assert_eq!(
///     api_first_match(&router, "GET", "/dashboard/", &fallback, &policy).map(|m| *m.handler),
///     Some("spa")
/// );
/// ```
pub fn api_first_match<'a, H>(
    router: &'a Router<H>,
    method: &str,
    path: &str,
    fallback: &'a H,
    fallback_policy: &'a RoutePolicy,
) -> Option<RouteMatch<'a, H>> {
    let canonical = normalize_spa_path(path);
    // Malformed encodings on SPA/API fallbacks are handled as no match here;
    // pipelines reject them earlier through canonical path validation.
    if let Some(matched) = router.match_route_checked(method, &canonical).ok().flatten() {
        return Some(matched);
    }
    if is_api_path(&canonical) {
        return None;
    }
    Some(RouteMatch {
        handler: fallback,
        params: BTreeMap::new(),
        policy: fallback_policy,
        pattern: "",
        name: None,
    })
}

#[cfg(test)]
#[path = "redirect_tests.rs"]
mod tests;
