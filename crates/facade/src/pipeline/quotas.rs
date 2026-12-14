//! Uniform quota installation and enforcement for [`Pipeline`].

use orion_contracts::DomainError;

use super::Pipeline;
use orion_resilience::{SlidingWindowLimiter, TokenBucketLimiter};

use crate::shared::Shared;
use crate::transport_quotas::UniformQuota;

impl Pipeline {
    /// Installs the uniform bandwidth, memory and response quota triple.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_facade::{Pipeline, UniformQuota};
    ///
    /// let pipeline = Pipeline::new().with_uniform_quota(UniformQuota::new(1_024, 4_096, 1_024));
    /// let _ = pipeline;
    /// ```
    #[must_use]
    pub fn with_uniform_quota(mut self, quota: UniformQuota) -> Self {
        self.uniform_quota = Some(quota);
        self
    }

    /// Returns the installed uniform quota, if any.
    #[must_use]
    pub const fn uniform_quota(&self) -> Option<UniformQuota> {
        self.uniform_quota
    }

    /// Resolves the maximum inbound body cap for `path` (route -> pipeline -> 64 KiB).
    pub(crate) fn effective_max_body_bytes(&self, path: &str) -> usize {
        let route_cap = orion_security::canonicalize_path(path).ok().and_then(|canonical| {
            self.route_table
                .as_ref()
                .and_then(|table| table.policy_for(&canonical))
                .and_then(|(_, policy)| policy.max_bytes)
        });
        route_cap
            .or(self.max_body_bytes)
            .map_or(crate::http_server::MAX_BODY_BYTES, |cap| {
                usize::try_from(cap).unwrap_or(usize::MAX)
            })
    }

    /// Charges an inbound payload against bandwidth and in-flight memory.
    pub(crate) fn charge_uniform_ingress(
        &mut self,
        bytes: usize,
        now_ms: u64,
    ) -> Result<(), DomainError> {
        if let Some(quota) = self.uniform_quota.as_mut() {
            quota.charge(u64::try_from(bytes).unwrap_or(u64::MAX), now_ms)
        } else {
            Ok(())
        }
    }

    /// Releases in-flight memory after the handler completes.
    pub(crate) fn release_uniform_ingress(&mut self, bytes: usize) {
        if let Some(quota) = self.uniform_quota.as_mut() {
            quota.release(u64::try_from(bytes).unwrap_or(u64::MAX));
        }
    }

    /// Sets the token-bucket quota for stage 4 (opt-in; keyed by subject
    /// like the post-auth rail, skipped for anonymous calls).
    #[must_use]
    pub fn with_token_bucket(mut self, limiter: TokenBucketLimiter) -> Self {
        self.token_bucket = Some(Shared::Owned(limiter));
        self
    }

    /// Sets the sliding-window quota for stage 4 (opt-in; keyed by subject
    /// like the post-auth rail, skipped for anonymous calls).
    #[must_use]
    pub fn with_sliding_window(mut self, limiter: SlidingWindowLimiter) -> Self {
        self.window_limiter = Some(Shared::Owned(limiter));
        self
    }

    /// Returns the consumer-resolved custom rate key for this request, if any.
    pub(super) fn custom_rate_key(&self, req: &super::PipelineRequest<'_>) -> Option<String> {
        if let Some(resolver) = self.rate_key_path_resolver.as_ref()
            && let Some(value) = resolver(req.ctx(), req.headers(), req.path()).filter(|v| !v.is_empty())
        {
            return Some(format!("custom:{value}"));
        }
        let resolver = self.rate_key_resolver.as_ref()?;
        resolver(req.ctx(), req.headers())
            .filter(|value| !value.is_empty())
            .map(|value| format!("custom:{value}"))
    }

    /// Applies the custom rate key resolver over a dimension-derived fallback.
    pub(super) fn resolved_rate_key(&self, req: &super::PipelineRequest<'_>, fallback: String) -> String {
        self.custom_rate_key(req).unwrap_or(fallback)
    }

    /// Consumes one token-bucket permit for the subject, if configured.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`RES_RATE_LIMITED`) when the bucket is empty.
    pub(crate) fn check_token_bucket(&mut self, req: &super::PipelineRequest<'_>, subject: Option<&str>, now_ms: u64) -> Result<(), DomainError> {
        let key = match super::stages::post_auth_key(subject) {
            Some(fallback) => Some(self.resolved_rate_key(req, fallback)),
            None => self.custom_rate_key(req),
        };
        match (self.token_bucket.as_mut(), key) {
            (Some(bucket), Some(key)) => bucket.lock().check_and_consume(&key, now_ms).map(|_| ()).map_err(DomainError::from),
            _ => Ok(()),
        }
    }

    /// Consumes one sliding-window permit for the subject, if configured.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`RES_RATE_LIMITED`) when the window is full.
    pub(crate) fn check_sliding_window(&mut self, req: &super::PipelineRequest<'_>, subject: Option<&str>, now_ms: u64) -> Result<(), DomainError> {
        let key = match super::stages::post_auth_key(subject) {
            Some(fallback) => Some(self.resolved_rate_key(req, fallback)),
            None => self.custom_rate_key(req),
        };
        match (self.window_limiter.as_mut(), key) {
            (Some(window), Some(key)) => window.lock().check_and_consume(&key, now_ms).map(|_| ()).map_err(DomainError::from),
            _ => Ok(()),
        }
    }

    /// Checks an outbound payload against the response ceiling.
    pub(crate) fn check_uniform_egress(&self, bytes: usize) -> Result<(), DomainError> {
        if let Some(quota) = self.uniform_quota {
            quota.check_response(u64::try_from(bytes).unwrap_or(u64::MAX))
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use orion_contracts::{
        BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, OperationCall,
        OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency,
        TenantScope, Uuid,
    };
    use orion_resilience::RateLimiter;

    use super::super::{Pipeline, PipelineRequest};
    use crate::shared::SharedGuards;

    #[derive(Debug)]
    struct Echo;

    impl OperationInvoker for Echo {
        fn invoke<'a>(
            &'a self,
            _ctx: &'a CallContext,
            _call: OperationCall,
        ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
            Box::pin(async move {
                Ok(OperationOutput { status: 200, payload: Vec::new(), metadata: BTreeMap::new() })
            })
        }
    }

    fn context() -> CallContext {
        CallContext::new(
            TenantScope::Global,
            CorrelationId::new(Uuid::from_bytes([5; 16])),
            CancellationToken::new(),
            ReadConsistency::Primary,
            ProjectionRole::Authenticated,
        )
    }

    fn call() -> OperationCall {
        OperationCall {
            operation: String::from("probe.run"),
            payload: Vec::new(),
            metadata: BTreeMap::new(),
        }
    }

    fn tenant_headers(tenant: Option<&str>) -> BTreeMap<String, String> {
        match tenant {
            Some(value) => BTreeMap::from([(String::from("x-tenant"), String::from(value))]),
            None => BTreeMap::new(),
        }
    }

    #[tokio::test]
    async fn custom_key_resolver_isolates_buckets_by_tenant() {
        let bundle = SharedGuards::new()
            .with_pre_rate_limiter(RateLimiter::new(1, 60_000))
            .with_rate_key_resolver(|_ctx, headers| headers.get("x-tenant").cloned());
        let mut pipeline = Pipeline::new().with_shared_bundle(&bundle);
        let ctx = context();
        let call = call();
        let echo = Echo;

        let first = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &echo, &tenant_headers(Some("a")), "GET", "/probe"))
            .await;
        assert_eq!(first.expect("first passes").status, 200, "first tenant-a request passes");
        let second = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &echo, &tenant_headers(Some("b")), "GET", "/probe"))
            .await;
        assert_eq!(second.expect("second passes").status, 200, "tenant-b has its own custom bucket");
        let third = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &echo, &tenant_headers(Some("a")), "GET", "/probe"))
            .await;
        assert_eq!(
            third.expect("limited outcome is a 429 output").status,
            429,
            "same tenant hits its already-consumed custom bucket"
        );
        let fourth = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &echo, &tenant_headers(None), "GET", "/probe"))
            .await;
        assert_eq!(fourth.expect("fourth passes").status, 200, "resolver returning None keeps the fallback bucket");
    }

    #[tokio::test]
    async fn without_resolver_tenants_share_the_fallback_bucket() {
        let bundle = SharedGuards::new().with_pre_rate_limiter(RateLimiter::new(1, 60_000));
        let mut pipeline = Pipeline::new().with_shared_bundle(&bundle);
        let ctx = context();
        let call = call();
        let echo = Echo;

        let first = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &echo, &tenant_headers(Some("a")), "GET", "/probe"))
            .await;
        assert_eq!(first.expect("first passes").status, 200, "first request passes");
        let second = pipeline
            .invoke(PipelineRequest::new(&ctx, &call, &echo, &tenant_headers(Some("b")), "GET", "/probe"))
            .await;
        assert_eq!(
            second.expect("limited outcome is a 429 output").status,
            429,
            "without a resolver the fallback bucket is shared"
        );
    }
}
