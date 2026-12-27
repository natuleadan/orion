//! Transport-agnostic HTTP request/response pipeline applying guards in a fixed order.
//!
//! The pipeline is independent of the socket layer: it can be mounted behind the
//! opt-in TLS acceptor or behind a trusted reverse proxy without changing behavior.
use orion_contracts::record_http_error;
use orion_resilience::{
    Bulkhead, BulkheadPermit, CallOutcome, TripGate, RateLimitDimension, RateLimiter,
};
use orion_security::canonicalize_path;
use crate::ceiling::MaxResponseBytes;
use crate::error::{DiagnosticTrace, ProblemContext, RestError};
use crate::extract::{reject_smuggling, require_host};
use self::compression::{CompressionInput, vary_accept_encoding};
#[cfg(feature = "compression")]
use self::compression::compression_allowed;
use crate::response::{ChunkSink, ResponseBody, ResponseBudget};
use crate::redirect::https_redirect_response;
use crate::router::{
    RouteGroup, RoutePolicy, Router, apply_rate_limit, check_header_block_limits,
    check_max_response_bytes, etag_matches, if_match_precondition, require_content_type,
};
pub use crate::http_types::{HttpRequest, HttpResponse};
/// Builds the per-host rate-limit bucket key, falling back to the global bucket.
fn normalized_bucket_host(request: &HttpRequest) -> String {
    match request.header("host") {
        Some(raw) => match orion_security::parse_host_authority(raw) {
            Ok((host, _port)) => host,
            Err(_) => raw.trim().to_ascii_lowercase(),
        },
        None => String::new(),
    }
}

fn bucket_key<'a>(host: Option<&'a str>, fallback: &'a mut String) -> &'a str {
    match host {
        Some(host) => {
            *fallback = RateLimitDimension::Ip.scoped_key(host);
            fallback.as_str()
        }
        None => "global",
    }
}
/// Policy for HTTP-to-HTTPS redirects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RedirectPolicy {
 /// Serve plain HTTP without redirecting.
    None,
 /// Redirect with `308 Permanent Redirect` preserving method and query.
    Https,
}
/// Cache posture for authenticated or sensitive responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CachePolicy {
 /// Public responses with a short shared cache lifetime.
    Public,
 /// `Cache-Control: no-store` plus `Vary: Authorization, Cookie`.
    NoStore,
}
/// Immutable guard configuration for [`HttpPipeline`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipelinePolicy {
    max_response_bytes: u64,
    response_ceiling: Option<MaxResponseBytes>,
    max_header_count: usize,
    max_header_bytes: usize,
    max_uri_bytes: usize,
    max_body_bytes: u64,
    rate_limit: u32,
    rate_window_ms: u64,
    redirect: RedirectPolicy,
    cache: CachePolicy,
    gzip_threshold: usize,
    allowed_hosts: Option<orion_security::AllowedHosts>,
    mutation_content_type: Option<&'static str>,
}
#[path = "pipeline_policy.rs"]
mod policy_impl;
/// Egress compression eligibility helpers.
#[path = "pipeline_compression.rs"]
pub mod compression;
#[path = "pipeline_fallback.rs"]
mod fallback_impl;
#[path = "pipeline_errors.rs"]
mod errors_impl;
#[cfg(test)]
#[path = "pipeline_tests.rs"]
mod tests;

/// Deterministic transport-layer REST pipeline: guards, rate limit, dispatch, preconditions, and egress policy.
/// It is a reusable library pipeline and is independent from the application server dispatch pipeline.
#[derive(Debug, Clone)]
pub struct HttpPipeline {
    router: Router<Vec<u8>>,
    policy: PipelinePolicy,
    limiter: RateLimiter,
    pub(crate) etag: String,
    deprecation_link: Option<String>,
    skip_paths: Vec<String>,
    breaker: Option<TripGate>,
    bulkhead: Option<Bulkhead>,
    not_found_handler: Option<fallback_impl::FallbackSlot<fallback_impl::NotFoundHandlerFn>>,
    method_not_allowed_handler:
        Option<fallback_impl::FallbackSlot<fallback_impl::MethodNotAllowedHandlerFn>>,
}
impl HttpPipeline {
 /// Creates an empty pipeline with the given guard policy.
    pub fn new(policy: PipelinePolicy) -> Self {
        let (limit, window) = policy.rate_limit_values();
        Self {
            router: Router::new(),
            limiter: RateLimiter::new(limit, window),
            policy,
            etag: String::from("\"orion-v1\""),
            deprecation_link: None,
            skip_paths: Vec::new(),
            breaker: None,
            bulkhead: None,
            not_found_handler: None,
            method_not_allowed_handler: None,
        }
    }
 /// Registers a route with a static response body.
    pub fn add_route(&mut self, method: &str, pattern: &str, body: Vec<u8>) {
        self.router.add_route(method, pattern, body);
    }
 /// Registers a route carrying an explicit per-route [`RoutePolicy`].
    pub fn add_route_with_policy(
        &mut self,
        method: &str,
        pattern: &str,
        body: Vec<u8>,
        policy: RoutePolicy,
    ) {
        self.router
            .add_route_with_policy(method, pattern, body, policy);
    }
    /// Registers a named [`RouteGroup`] over several routes at once.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_transport_rest::{CachePolicy, HttpPipeline, PipelinePolicy, RedirectPolicy, RouteGroup, RoutePolicy};
    /// let mut pipeline = HttpPipeline::new(PipelinePolicy::new().with_posture(RedirectPolicy::None, CachePolicy::NoStore));
    /// let group = RouteGroup::new("/v1", RoutePolicy::new());
    /// pipeline.register_group(&group, vec![("GET", "/users", b"ok".to_vec())]);
    /// ```
    pub fn register_group(&mut self, group: &RouteGroup, routes: Vec<(&str, &str, Vec<u8>)>) {
        self.router.register_group(group, routes);
    }
 /// Registers a canonical-path prefix bypassing rate limiting (e.g. health probes under storms).
    #[must_use]
    pub fn with_skip_path(mut self, prefix: &str) -> Self {
        if !prefix.is_empty() {
            self.skip_paths.push(String::from(prefix));
        }
        self
    }
 /// Sets the circuit breaker consulted before dispatch.
    #[must_use]
    pub fn with_breaker(mut self, breaker: TripGate) -> Self {
        self.breaker = Some(breaker);
        self
    }
 /// Sets the concurrency bulkhead bounding in-flight dispatches.
    #[must_use]
    pub fn with_bulkhead(mut self, bulkhead: Bulkhead) -> Self {
        self.bulkhead = Some(bulkhead);
        self
    }
 /// Sets the current entity tag used for `If-None-Match` preconditions.
    pub fn set_etag(&mut self, etag: &str) {
        self.etag = String::from(etag);
    }
 /// Enables a RFC 8288 deprecation link on every successful response.
    pub fn set_deprecation_link(&mut self, url: &str) {
        self.deprecation_link = Some(String::from(url));
    }
    pub(crate) fn response_limit(&self) -> u64 { self.policy.response_limit() }
    pub(crate) const fn cache_policy(&self) -> CachePolicy { self.policy.cache }
    pub(crate) fn deprecation_link(&self) -> Option<&str> { self.deprecation_link.as_deref() }
    #[cfg(feature = "compression")]
    pub(crate) const fn gzip_threshold(&self) -> usize { self.policy.gzip_threshold }
    fn acquire_bulkhead(&self) -> Result<Option<BulkheadPermit>, RestError> {
        match self.bulkhead.as_ref() {
            Some(bulkhead) => bulkhead
                .try_acquire()
                .map(Some)
                .map_err(|_exhausted| RestError::ServiceUnavailable),
            None => Ok(None),
        }
    }
 /// Processes a request and always returns a concrete response, including error statuses.
    pub fn handle(&mut self, request: &HttpRequest) -> HttpResponse {
        let Ok(canonical) = canonicalize_path(request.path()) else {
            return Self::error_response_for(request, &RestError::BadRequest("non-canonical path"));
        };
        if let Some(ref mut breaker) = self.breaker && breaker.allow(request.now_ms, None).is_err() {
            return Self::error_response_for(request, &RestError::ServiceUnavailable);
        }
        let response = self.handle_inner(request, &canonical);
        if let Some(ref mut breaker) = self.breaker {
            let outcome = match response.status() {
                0..=399 => CallOutcome::Success,
                400..=499 => CallOutcome::ClientError,
                _ => CallOutcome::ServerFailure,
            };
            breaker.record_outcome(outcome, request.now_ms, None);
        }
        response
    }
    fn handle_inner(&mut self, request: &HttpRequest, canonical: &str) -> HttpResponse {
        let host = match self.guards(request) {
            Ok(host) => host,
            Err(error) => return Self::error_response_for(request, &error),
        };
        if !crate::extract::query_is_safe(request.query()) {
            return Self::error_response_for(request, &RestError::BadRequest("invalid query parameter"));
        }
        if request.method().is_mutation()
            && let Some(expected) = self.policy.mutation_content_type
            && let Err(error) = require_content_type(request.header("content-type"), expected)
        {
            return Self::error_response_for(request, &error);
        }
        let skip = self
            .skip_paths
            .iter()
            .any(|prefix| canonical.starts_with(prefix));
        if !skip {
            let mut fallback = String::new();
            let normalized_host = normalized_bucket_host(request);
            let key = bucket_key(Some(&normalized_host), &mut fallback);
            if apply_rate_limit(&mut self.limiter, key, request.now_ms).is_err() {
                return self.rate_limited_response_for(request);
            }
        }
        if self.policy.redirect == RedirectPolicy::Https {
            return Self::redirect_response(host, request);
        }
        let target = if request.query().is_empty() {
            String::from(request.path())
        } else {
            format!("{}?{}", request.path(), request.query())
        };
        if let crate::router::RouteResolution::TrailingSlashRedirect { location } =
            self.router.resolve(request.method().as_str(), &target)
        {
            let mut response = HttpResponse::new(307);
            response.push_header("Location", &location);
            response.push_header("Cache-Control", "no-store");
            return response;
        }
        let matched = match self.router.match_route_checked(request.method().as_str(), canonical) {
            Ok(matched) => matched,
            Err(error) => return Self::error_response_for(request, &error),
        };
        let Some(matched) = matched else {
            return self.fallback_response(request, canonical);
        };
        let cap = matched.policy.max_bytes.or(Some(self.policy.max_body_bytes));
        if let Some(cap) = cap
            && u64::try_from(request.body().len()).unwrap_or(u64::MAX) > cap
        {
            return Self::error_response_for(request, &RestError::PayloadLimitExceeded);
        }
        let _permit = match self.acquire_bulkhead() {
            Ok(permit) => permit,
            Err(error) => return Self::error_response_for(request, &error),
        };
        if let Err(error) = if_match_precondition(request.header("if-match"), &self.etag) {
            return Self::error_response_for(request, &error);
        }
        if etag_matches(request.header("if-none-match"), &self.etag) {
            return self.success_response(request, 304, Vec::new(), ResponseBody::Absent);
        }
        let body = matched.handler.clone();
        if let Err(error) = check_max_response_bytes(
            u64::try_from(body.len()).unwrap_or(u64::MAX),
            self.response_limit(),
        ) {
            return Self::error_response_for(request, &error);
        }
        self.success_response(request, 200, body, ResponseBody::Present)
    }
 /// Streams chunks to `sink` with an O(1) per-chunk response budget.
 ///
 /// Unlike [`Self::handle`], this path never buffers the whole body: a runaway handler is cut
 /// off before the next chunk is written. Guards and preconditions still apply.
    pub fn stream_to(
        &mut self,
        request: &HttpRequest,
        chunks: impl IntoIterator<Item = Vec<u8>>,
        sink: &mut dyn ChunkSink,
    ) -> HttpResponse {
        let host = match self.guards(request) {
            Ok(host) => host,
            Err(error) => return Self::error_response_for(request, &error),
        };
        if !crate::extract::query_is_safe(request.query()) {
            return Self::error_response_for(request, &RestError::BadRequest("invalid query parameter"));
        }
        if request.method().is_mutation()
            && let Some(expected) = self.policy.mutation_content_type
            && let Err(error) = require_content_type(request.header("content-type"), expected)
        {
            return Self::error_response_for(request, &error);
        }
        let mut fallback = String::new();
        let normalized_host = normalized_bucket_host(request);
        let key = bucket_key(Some(&normalized_host), &mut fallback);
        if apply_rate_limit(&mut self.limiter, key, request.now_ms).is_err() {
            return self.rate_limited_response_for(request);
        }
        if self.policy.redirect == RedirectPolicy::Https {
            return Self::redirect_response(host, request);
        }
        if let Err(error) = if_match_precondition(request.header("if-match"), &self.etag) {
            return Self::error_response_for(request, &error);
        }
        if etag_matches(request.header("if-none-match"), &self.etag) {
            return self.success_response(request, 304, Vec::new(), ResponseBody::Absent);
        }
        let mut budget = ResponseBudget::new(self.policy.response_limit());
        for chunk in chunks {
            if let Err(error) = budget.consume(chunk.len()) {
                return Self::error_response_for(request, &error);
            }
            if let Err(error) = sink.write_chunk(&chunk) {
                return Self::error_response_for(request, &error);
            }
        }
        let mut response = self.success_response(request, 200, Vec::new(), ResponseBody::Streamed);
        response.push_header("Transfer-Encoding", "chunked");
        response
    }
    pub(crate) fn guards<'a>(&self, request: &'a HttpRequest) -> Result<&'a str, RestError> {
        let host = require_host(request.headers())?;
        if let Some(allowed) = &self.policy.allowed_hosts {
            allowed.validate(host).map_err(|_e| RestError::Forbidden)?;
        }
        reject_smuggling(request.headers())?;
        let pairs: Vec<(&str, &str)> = request
            .headers()
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str()))
            .collect();
        check_header_block_limits(
            pairs,
            self.policy.max_header_count,
            self.policy.max_header_bytes,
        )?;
        let target_len = request.path().len().saturating_add(1).saturating_add(request.query().len());
        if target_len > self.policy.max_uri_bytes {
            return Err(RestError::UriTooLong);
        }
        if request
            .header("expect")
            .is_some_and(|value| value.eq_ignore_ascii_case("100-continue"))
            && u64::try_from(request.body().len()).unwrap_or(u64::MAX) > self.policy.max_body_bytes
        {
            return Err(RestError::PayloadLimitExceeded);
        }
        Ok(host)
    }
    fn redirect_response(host: &str, request: &HttpRequest) -> HttpResponse {
        let (status, headers, body) = https_redirect_response(
            host,
            &format!("{}{}", request.path(), Self::query_suffix(request.query())),
        );
        let mut response = HttpResponse::new(status);
        for (name, value) in headers {
            response.push_header(&name, &value);
        }
        response.body = body;
        response
    }
    #[cfg(feature = "assets")]
    pub(crate) fn apply_request_guards(
        &mut self,
        request: &HttpRequest,
    ) -> Result<(), HttpResponse> {
        if let Err(error) = self.guards(request) {
            return Err(Self::error_response_for(request, &error));
        }
        let mut fallback = String::new();
        let normalized_host = normalized_bucket_host(request);
        let key = bucket_key(Some(&normalized_host), &mut fallback);
        if apply_rate_limit(&mut self.limiter, key, request.now_ms).is_err() {
            return Err(self.rate_limited_response(request));
        }
        Ok(())
    }
    pub(crate) fn rate_limited_response(&self, request: &HttpRequest) -> HttpResponse {
        record_http_error();
        let (limit, window) = self.policy.rate_limit_values();
        let window_seconds = (window / 1_000).max(1);
        let mut fallback = String::new();
        let normalized_host = normalized_bucket_host(request);
        let key = bucket_key(Some(&normalized_host), &mut fallback);
        let retry_seconds = self.limiter.window_resets_in_ms(key, request.now_ms).div_ceil(1_000).max(1);
        let mut response = HttpResponse::new(429);
        response.push_header("Cache-Control", "no-store");
        response.push_header("RateLimit", &format!("limit={limit}, remaining=0, reset={retry_seconds}"));
        response.push_header("RateLimit-Limit", &limit.to_string());
        response.push_header("RateLimit-Remaining", "0");
        response.push_header("RateLimit-Reset", &retry_seconds.to_string());
        response.push_header("RateLimit-Policy", &format!("{limit};w={window_seconds};burst={limit}"));
        response.push_header("Retry-After", &retry_seconds.to_string());
        response.body = RestError::RateLimited.to_problem_json().into_bytes();
        response.push_header("Content-Type", "application/problem+json");
        response
    }
    pub(crate) fn success_response(
        &self,
        request: &HttpRequest,
        status: u16,
        body: Vec<u8>,
        body_state: ResponseBody,
    ) -> HttpResponse {
        let mut response = HttpResponse::new(status);
        response.push_header("ETag", &self.etag);
        response.push_header("Content-Type", "application/json");
        let compression = CompressionInput {
            status,
            body_len: body.len(),
            threshold: self.policy.gzip_threshold,
            path: request.path(),
            content_type: "application/json",
            accept: request.header("accept").unwrap_or(""),
        };
        let mut vary = String::new();
        if self.cache_policy() == CachePolicy::NoStore {
            response.push_header("Cache-Control", "no-store");
            vary.push_str("Authorization, Cookie");
        } else {
            response.push_header("Cache-Control", "public, max-age=60");
        }
        if let Some(link) = self.deprecation_link() {
            response.push_header("Link", &format!("<{link}>; rel=\"deprecation\""));
            response.push_header("Deprecation", "@0");
            response.push_header("Sunset", "Wed, 31 Dec 2031 23:59:59 GMT");
        }
        if body_state == ResponseBody::Present {
            #[cfg(feature = "compression")]
            let body = if request
                .header("accept-encoding")
                .is_some_and(|value| {
                    crate::router::negotiate_accept(Some(value), &["gzip", "identity"])
                        .is_ok_and(|coding| coding == "gzip")
                })
                && compression_allowed(&compression)
            {
                response.push_header("Content-Encoding", "gzip");
                orion_codec::gzip_compress(&body)
            } else {
                body
            };
            if let Err(error) = check_max_response_bytes(
                u64::try_from(body.len()).unwrap_or(u64::MAX),
                self.response_limit(),
            ) {
                return Self::error_response_for(request, &error);
            }
            response.body = body;
        }
        if vary_accept_encoding(&compression) {
            if !vary.is_empty() {
                vary.push_str(", ");
            }
            vary.push_str("Accept-Encoding");
        }
        if !vary.is_empty() {
            response.push_header("Vary", &vary);
        }
        if body_state != ResponseBody::Streamed {
            response.push_header("Content-Length", &response.body.len().to_string());
        }
        response
    }
    pub(crate) fn error_response_for(request: &HttpRequest, error: &RestError) -> HttpResponse {
        if error.status_code() >= 500 {
            DiagnosticTrace::capture(error).emit_private();
        } else {
            record_http_error();
        }
        let context = ProblemContext::from_request(request);
        let request_id = context.request_id_header();
        let mut response = HttpResponse::new(error.status_code());
        response.push_header("Content-Type", "application/problem+json");
        response.push_header("Cache-Control", "no-store");
        response.push_header("X-Request-Id", &request_id);
        response.push_header("X-Request-Timestamp", &context.timestamp_ms().to_string());
        response.body = error.to_problem_json_with(&context).into_bytes();
        response
    }
}
