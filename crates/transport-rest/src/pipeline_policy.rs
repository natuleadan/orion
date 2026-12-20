//! Builder and constant defaults for the immutable REST pipeline policy.

use crate::ceiling::MaxResponseBytes;

use super::{CachePolicy, PipelinePolicy, RedirectPolicy};

impl Default for PipelinePolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl PipelinePolicy {
    /// Creates the strict default policy (4 MiB responses, 64 headers / 8 KiB, 60 req/min).
    pub const fn new() -> Self {
        Self {
            max_response_bytes: 4 * 1024 * 1024,
            response_ceiling: None,
            max_header_count: 64,
            max_header_bytes: 8 * 1024,
            max_uri_bytes: 8 * 1024,
            max_body_bytes: 1024 * 1024,
            rate_limit: 60,
            rate_window_ms: 60_000,
            redirect: RedirectPolicy::Https,
            cache: CachePolicy::Public,
            gzip_threshold: 256,
            allowed_hosts: None,
        }
    }

    /// Replaces the response byte ceiling.
    #[must_use]
    pub const fn with_max_response_bytes(mut self, max: u64) -> Self {
        self.max_response_bytes = max;
        self
    }

    /// Replaces the response ceiling with a typed strict or unlimited policy.
    #[must_use]
    pub const fn with_response_ceiling(mut self, ceiling: MaxResponseBytes) -> Self {
        self.response_ceiling = Some(ceiling);
        self
    }

    /// Returns the configured response byte ceiling.
    pub(crate) fn response_limit(&self) -> u64 {
        match self.response_ceiling {
            Some(ceiling) => ceiling.cap(),
            None => self.max_response_bytes,
        }
    }

    /// Replaces the rate limit and its window.
    #[must_use]
    pub const fn with_rate_limit(mut self, limit: u32, window_ms: u64) -> Self {
        self.rate_limit = limit;
        self.rate_window_ms = window_ms;
        self
    }

    /// Replaces the redirect and cache postures.
    #[must_use]
    pub const fn with_posture(mut self, redirect: RedirectPolicy, cache: CachePolicy) -> Self {
        self.redirect = redirect;
        self.cache = cache;
        self
    }

    /// Replaces the request-target and buffered-body ceilings.
    #[must_use]
    pub const fn with_request_limits(mut self, max_uri_bytes: usize, max_body_bytes: u64) -> Self {
        self.max_uri_bytes = max_uri_bytes;
        self.max_body_bytes = max_body_bytes;
        self
    }

    /// Replaces the minimum body size eligible for `gzip`.
    #[must_use]
    pub const fn with_gzip_threshold(mut self, threshold: usize) -> Self {
        self.gzip_threshold = threshold;
        self
    }

    /// Restricts accepted `Host` authorities to an allowlist (exact and
    /// `*.domain` wildcard patterns, normalized at construction).
    #[must_use]
    pub fn with_allowed_hosts(mut self, allowed: orion_security::AllowedHosts) -> Self {
        self.allowed_hosts = Some(allowed);
        self
    }

    /// Returns the configured rate-limit values for `RateLimit` headers.
    pub const fn rate_limit_values(&self) -> (u32, u64) {
        (self.rate_limit, self.rate_window_ms)
    }
}
