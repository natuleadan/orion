//! Uniform quota installation and enforcement for [`Pipeline`].

use orion_contracts::DomainError;

use super::Pipeline;
use orion_resilience::{SlidingWindowLimiter, TokenBucketLimiter};

use crate::shared::Shared;
use crate::transport_quotas::UniformQuota;

#[path = "quota_grants.rs"]
mod grants_impl;
pub use grants_impl::{QuotaRefundPolicy, RateLimitHeaderMode};
pub(super) use grants_impl::{QuotaGrant, QuotaGrants, bound_rate_key};

impl Pipeline {
    /// Installs the uniform bandwidth, memory and response quota triple.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_server::{Pipeline, UniformQuota};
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
        let route_cap = self.route_table.as_ref().and_then(|table| {
            orion_security::canonicalize_path(path)
                .ok()
                .and_then(|canonical| table.policy_for(&canonical))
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
            return Some(bound_rate_key(format!("custom:{value}")));
        }
        let resolver = self.rate_key_resolver.as_ref()?;
        resolver(req.ctx(), req.headers())
            .filter(|value| !value.is_empty())
            .map(|value| bound_rate_key(format!("custom:{value}")))
    }

    /// Applies the custom rate key resolver over a dimension-derived fallback.
    pub(super) fn resolved_rate_key(&self, req: &super::PipelineRequest<'_>, fallback: String) -> String {
        self.custom_rate_key(req).unwrap_or_else(|| bound_rate_key(fallback))
    }

    /// Consumes one token-bucket permit for the subject, if configured.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`RES_RATE_LIMITED`) when the bucket is empty.
    pub(crate) fn check_token_bucket(&mut self, req: &super::PipelineRequest<'_>, subject: Option<&str>, now_ms: u64) -> crate::pipeline::quota_headers::QuotaResult<()> {
        let key = match super::stages::post_auth_key(subject) {
            Some(fallback) => Some(self.resolved_rate_key(req, fallback)),
            None => self.custom_rate_key(req),
        };
        match (self.token_bucket.as_mut(), key) {
            (Some(bucket), Some(key)) => {
                let mut guard = bucket.lock();
                match guard.check_and_consume(&key, now_ms) {
                    Ok(_) => {
                        let grant = QuotaGrant {
                            key: key.clone(),
                            window_start: 0,
                            limit: u64::from(guard.burst().get()),
                            remaining: u64::from(guard.remaining(&key, now_ms)),
                            reset_after_ms: guard.retry_after_ms(&key, now_ms),
                        };
                        self.quota_grants.token = Some(grant);
                        Ok(())
                    }
                    Err(_) => Err(crate::pipeline::quota_headers::RateLimited {
                        retry_after_ms: guard.retry_after_ms(&key, now_ms),
                        limit: u64::from(guard.burst().get()),
                        remaining: u64::from(guard.remaining(&key, now_ms)),
                    }),
                }
            }
            _ => Ok(()),
        }
    }

    /// Consumes one sliding-window permit for the subject, if configured.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`RES_RATE_LIMITED`) when the window is full.
    pub(crate) fn check_sliding_window(&mut self, req: &super::PipelineRequest<'_>, subject: Option<&str>, now_ms: u64) -> crate::pipeline::quota_headers::QuotaResult<()> {
        let key = match super::stages::post_auth_key(subject) {
            Some(fallback) => Some(self.resolved_rate_key(req, fallback)),
            None => self.custom_rate_key(req),
        };
        match (self.window_limiter.as_mut(), key) {
            (Some(window), Some(key)) => {
                let mut guard = window.lock();
                match guard.check_and_consume(&key, now_ms) {
                    Ok(_) => {
                        let grant = QuotaGrant {
                            key: key.clone(),
                            window_start: 0,
                            limit: u64::from(guard.limit()),
                            remaining: u64::from(guard.remaining(&key, now_ms)),
                            reset_after_ms: guard.retry_after_ms(&key, now_ms),
                        };
                        self.quota_grants.sliding = Some(grant);
                        Ok(())
                    }
                    Err(_) => Err(crate::pipeline::quota_headers::RateLimited {
                        retry_after_ms: guard.retry_after_ms(&key, now_ms),
                        limit: u64::from(guard.limit()),
                        remaining: u64::from(guard.remaining(&key, now_ms)),
                    }),
                }
            }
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

    #[tokio::test]
    async fn post_auth_token_bucket_rejection_carries_rate_headers() {
        struct SubjectInvoker;
        impl OperationInvoker for SubjectInvoker {
            fn invoke<'a>(&'a self, _ctx: &'a CallContext, _call: OperationCall) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
                Box::pin(async { Ok(OperationOutput { status: 200, payload: Vec::new(), metadata: BTreeMap::new() }) })
            }
        }
        struct AllowAuth;
        impl crate::pipeline::AuthHook for AllowAuth {
            fn authenticate(&self, _headers: &BTreeMap<String, String>) -> Result<Option<String>, DomainError> {
                Ok(Some(String::from("subject-1")))
            }
        }
        let bucket = orion_resilience::TokenBucketLimiter::new(
            orion_resilience::TokensPerSecond::new(1),
            orion_resilience::BurstTokens::new(1),
        );
        let mut pipeline = Pipeline::new().with_auth(Box::new(AllowAuth)).with_token_bucket(bucket);
        let ctx = context();
        let call = call();
        let invoker = SubjectInvoker;
        let first = pipeline.invoke(PipelineRequest::new(&ctx, &call, &invoker, &BTreeMap::new(), "GET", "/probe")).await.expect("first passes");
        assert_eq!(first.status, 200, "first token consumed");
        let second = pipeline.invoke(PipelineRequest::new(&ctx, &call, &invoker, &BTreeMap::new(), "GET", "/probe")).await.expect("limited is an output");
        assert_eq!(second.status, 429, "empty bucket maps to 429");
        assert_eq!(second.metadata.get("Retry-After").map(String::as_str), Some("1"), "exact wait from the limiter");
        assert_eq!(second.metadata.get("RateLimit-Limit").map(String::as_str), Some("1"), "burst rendered as limit");
        assert_eq!(second.metadata.get("RateLimit-Remaining").map(String::as_str), Some("0"), "nothing remains");
    }

    #[tokio::test]
    async fn route_breaker_opens_with_retry_after_after_failures() {
        struct FailingInvoker;
        impl OperationInvoker for FailingInvoker {
            fn invoke<'a>(&'a self, _ctx: &'a CallContext, _call: OperationCall) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
                Box::pin(async { Err(DomainError::new(orion_contracts::ErrorKind::Internal, "DOWN", "downstream down")) })
            }
        }
        let route_table = crate::route_policies::RouteTable::new().group("g", crate::route_policies::RoutePolicy::new()).route("/probe", "g");
        let mut pipeline = Pipeline::new().with_route_table(route_table).with_route_breaker("/probe", orion_resilience::TripGate::new(2, 30_000));
        let ctx = context();
        let call = call();
        let invoker = FailingInvoker;
        for attempt in 0..2 {
            let _ = pipeline.invoke(PipelineRequest::new(&ctx, &call, &invoker, &BTreeMap::new(), "GET", "/probe")).await;
            let _ = attempt;
        }
        let rejected = pipeline.invoke(PipelineRequest::new(&ctx, &call, &invoker, &BTreeMap::new(), "GET", "/probe")).await.expect("open circuit is an output, not a panic");
        assert_eq!(rejected.status, 503, "open route breaker maps to 503");
        assert!(rejected.metadata.get("Retry-After").is_some_and(|value| value.parse::<u64>().is_ok_and(|seconds| seconds >= 29)), "retry-after near the cooldown: {:?}", rejected.metadata);
    }

    #[tokio::test]
    async fn gcra_pre_auth_rejection_carries_exact_wait() {
        struct EchoOk;
        impl OperationInvoker for EchoOk {
            fn invoke<'a>(&'a self, _ctx: &'a CallContext, _call: OperationCall) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
                Box::pin(async { Ok(OperationOutput { status: 200, payload: Vec::new(), metadata: BTreeMap::new() }) })
            }
        }
        let limiter = orion_resilience::GcraLimiter::try_from_parts(1_000, 1).expect("valid gcra policy");
        let mut pipeline = Pipeline::new().with_pre_gcra_limit(limiter);
        let ctx = context();
        let call = call();
        let invoker = EchoOk;
        // Same logical instant: first admitted, second paced by exactly one interval.
        let first = pipeline.invoke(PipelineRequest::new(&ctx, &call, &invoker, &BTreeMap::new(), "GET", "/probe")).await.expect("first passes");
        assert_eq!(first.status, 200, "first gcra call admitted");
        let second = pipeline.invoke(PipelineRequest::new(&ctx, &call, &invoker, &BTreeMap::new(), "GET", "/probe")).await.expect("paced is an output");
        assert_eq!(second.status, 429, "paced gcra call maps to 429");
        assert_eq!(second.metadata.get("Retry-After").map(String::as_str), Some("1"), "exact gcra wait ceiled to seconds");
        assert_eq!(second.metadata.get("RateLimit-Limit").map(String::as_str), Some("1"), "burst rendered as limit");
    }

    #[tokio::test]
    async fn route_breaker_counts_ok_5xx_outputs_as_failures() {
        struct FivexxInvoker;
        impl OperationInvoker for FivexxInvoker {
            fn invoke<'a>(&'a self, _ctx: &'a CallContext, _call: OperationCall) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
                Box::pin(async { Ok(OperationOutput { status: 503, payload: Vec::new(), metadata: BTreeMap::new() }) })
            }
        }
        let route_table = crate::route_policies::RouteTable::new().group("g", crate::route_policies::RoutePolicy::new()).route("/probe", "g");
        let mut pipeline = Pipeline::new().with_route_table(route_table).with_route_breaker("/probe", orion_resilience::TripGate::new(2, 30_000));
        let ctx = context();
        let call = call();
        let invoker = FivexxInvoker;
        for _ in 0..2 {
            let out = pipeline.invoke(PipelineRequest::new(&ctx, &call, &invoker, &BTreeMap::new(), "GET", "/probe")).await.expect("failure output");
            assert_eq!(out.status, 503, "handler 5xx output passes through");
        }
        let rejected = pipeline.invoke(PipelineRequest::new(&ctx, &call, &invoker, &BTreeMap::new(), "GET", "/probe")).await.expect("open circuit is an output");
        assert_eq!(rejected.status, 503, "open circuit maps to 503");
        assert!(rejected.metadata.contains_key("Retry-After"), "open circuit carries Retry-After: {:?}", rejected.metadata);
    }

    #[tokio::test]
    async fn route_breaker_refusal_refunds_authorized_quota() {
        struct FailingEcho;
        impl OperationInvoker for FailingEcho {
            fn invoke<'a>(&'a self, _ctx: &'a CallContext, _call: OperationCall) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
                Box::pin(async { Err(DomainError::new(orion_contracts::ErrorKind::Internal, "PROBE_DOWN", "probe downstream down")) })
            }
        }
        let route_table = crate::route_policies::RouteTable::new().group("g", crate::route_policies::RoutePolicy::new()).route("/probe", "g");
        let mut pipeline = Pipeline::new()
            .with_route_table(route_table)
            .with_pre_rate_limit(RateLimiter::new(1, 60_000))
            .with_route_breaker("/probe", orion_resilience::TripGate::new(1, 30_000));
        let ctx = context();
        let call = call();
        let invoker = FailingEcho;
        let first = pipeline.invoke(PipelineRequest::new(&ctx, &call, &invoker, &BTreeMap::new(), "GET", "/probe").with_client_ip("203.0.113.9")).await;
        assert!(first.is_err(), "first call reaches the failing handler and opens the breaker");
        for _ in 0..3 {
            let refused = pipeline.invoke(PipelineRequest::new(&ctx, &call, &invoker, &BTreeMap::new(), "GET", "/probe").with_client_ip("203.0.113.9")).await.expect("refusal is an output");
            assert_eq!(refused.status, 503, "refunded quota never turns the open-breaker refusal into a 429");
            assert!(refused.metadata.contains_key("Retry-After"), "refusal carries Retry-After: {:?}", refused.metadata);
        }
    }

    #[tokio::test]
    async fn selected_breaker_never_double_admits_with_global_and_route() {
        struct OkFailInvoker;
        impl OperationInvoker for OkFailInvoker {
            fn invoke<'a>(&'a self, _ctx: &'a CallContext, _call: OperationCall) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
                Box::pin(async { Ok(OperationOutput { status: 200, payload: Vec::new(), metadata: BTreeMap::new() }) })
            }
        }
        let route_table = crate::route_policies::RouteTable::new().group("g", crate::route_policies::RoutePolicy::new()).route("/probe", "g");
        let mut pipeline = Pipeline::new()
            .with_route_table(route_table)
            .with_breaker(orion_resilience::TripGate::new(100, 30_000))
            .with_route_breaker("/probe", orion_resilience::TripGate::new(100, 30_000));
        let ctx = context();
        let call = call();
        let invoker = OkFailInvoker;
        for _ in 0..3 {
            let out = pipeline.invoke(PipelineRequest::new(&ctx, &call, &invoker, &BTreeMap::new(), "GET", "/probe")).await.expect("call passes");
            assert_eq!(out.status, 200, "both breakers configured still admit once");
        }
    }
    #[tokio::test]
    async fn half_open_probe_is_released_when_the_call_times_out() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct ScriptedInvoker {
            calls: std::sync::Arc<AtomicUsize>,
        }
        impl OperationInvoker for ScriptedInvoker {
            fn invoke<'a>(&'a self, _ctx: &'a CallContext, _call: OperationCall) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
                Box::pin(async move {
                    let n = self.calls.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        return Err(DomainError::new(orion_contracts::ErrorKind::Internal, "PROBE_DOWN", "probe downstream down"));
                    }
                    if n == 1 {
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    }
                    Ok(OperationOutput { status: 200, payload: Vec::new(), metadata: BTreeMap::new() })
                })
            }
        }
        let route_table = crate::route_policies::RouteTable::new().group("g", crate::route_policies::RoutePolicy::new()).route("/probe", "g");
        let bundle = SharedGuards::new().with_route_breaker("/probe", orion_resilience::TripGate::new(1, 1));
        let invoker = ScriptedInvoker { calls: std::sync::Arc::new(AtomicUsize::new(0)) };
        let ctx = context();
        let call = call();
        // First call opens the breaker (threshold 1); its pipeline drops after.
        {
            let mut pipeline = Pipeline::new().with_route_table(route_table.clone()).with_shared_bundle(&bundle);
            let first = pipeline.invoke(PipelineRequest::new(&ctx, &call, &invoker, &BTreeMap::new(), "GET", "/probe")).await;
            assert!(first.is_err(), "first call reaches the failing handler and opens the breaker");
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        // Cooldown elapsed: the probe is admitted, then killed by the 10 ms
        // pipeline timeout while the handler sleeps. Dropping that pipeline
        // must release the probe slot via the RAII guard.
        {
            let mut pipeline = Pipeline::new().with_route_table(route_table.clone()).with_shared_bundle(&bundle).with_timeout_ms(10);
            let probed = pipeline.invoke(PipelineRequest::new(&ctx, &call, &invoker, &BTreeMap::new(), "GET", "/probe")).await;
            assert!(probed.is_err(), "probe call times out mid-flight");
        }
        // A fresh pipeline over the same shared breaker admits a new probe
        // instead of rejecting it forever as a concurrent probe.
        let mut pipeline = Pipeline::new().with_route_table(route_table).with_shared_bundle(&bundle).with_timeout_ms(10);
        let third = pipeline.invoke(PipelineRequest::new(&ctx, &call, &invoker, &BTreeMap::new(), "GET", "/probe")).await.expect("released probe admits a new call");
        assert_eq!(third.status, 200, "new probe reaches the handler after the timed-out one was released");
    }

}
