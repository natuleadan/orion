//! Canonical seven-stage operation pipeline with typed short-circuit semantics.
//!
//! Stages mirror the fixed order declared by `orion-runtime`: edge validation,
//! canonical routing, route-aware policies and authentication, authorization
//! and post-auth quotas, extractors with a raw-body digest, resilience plus
//! application dispatch, and error translation with safe output.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use self::stages::{cancelled, now_millis};
use orion_contracts::{CallContext, DomainError, ErrorKind, OperationOutput};
use orion_resilience::{
    BruteForceProtector, Bulkhead, TripGate, FailurePolicy, GcraLimiter, IdempotencyGuard,
    LoadShedder, RateLimiter, RetryPolicy, SlidingWindowLimiter, TokenBucketLimiter,
};
use orion_runtime::{HookRegistry, PipelineStage, StageChain};
use orion_security::AllowedHosts;
use crate::pipeline_hooks::{StageHook, run_hooks_before, run_remaining_hooks};
use crate::route_policies::{RoutePolicy, RouteTable};
use crate::shared::{Shared, SharedGuards};
pub use crate::pipeline_request::PipelineRequest;
use crate::transport_quotas::UniformQuota;
mod stages;
mod quotas;
pub(crate) mod quota_headers;
mod error_chain;
mod dispatch_budget;
mod invoke;
mod pre_filter;
pub(crate) mod panic_guard;
mod guards;
pub use guards::RouteGuard;
#[path = "keepalive.rs"]
mod keepalive;
pub use keepalive::{HttpKeepAliveBuffer, KeepAliveView};
mod response_policies;
mod identity;
mod minimal;
pub use identity::AuthIdentity;
/// Authentication hook used by stage 3.
pub trait AuthHook: Send + Sync {
    /// Resolves a subject from headers, returning `None` for public calls.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when credentials are present but invalid.
    fn authenticate(
        &self,
        headers: &BTreeMap<String, String>,
    ) -> Result<Option<String>, DomainError>;
    /// Resolves full identity metadata (subject, optional tenant, assigned roles).
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when credentials are present but invalid.
    fn authenticate_identity(
        &self,
        headers: &BTreeMap<String, String>,
    ) -> Result<Option<AuthIdentity>, DomainError> {
        self.authenticate(headers).map(|opt| opt.map(AuthIdentity::new))
    }
    /// Verifies a fresh MFA step-up token for an authenticated subject.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`Forbidden`) when step-up is unavailable.
    fn require_mfa_step_up(
        &self,
        _headers: &BTreeMap<String, String>,
        _subject: &str,
        _now_unix: u64,
        _max_age_secs: u64,
    ) -> Result<(), DomainError> {
        Err(DomainError::new(ErrorKind::Forbidden, "AUTH_MFA_UNSUPPORTED", "step-up unavailable"))
    }
}
/// Shared live feature-flag evaluator used by route gates.
type FeatureChecker = Arc<dyn Fn(&str) -> bool + Send + Sync>;
/// Seven-stage pipeline composed from Sans-IO policies and the operation port.
pub struct Pipeline {
    allowed_hosts: Option<AllowedHosts>, allowed_origins: Option<Vec<String>>, skip_paths: Vec<String>,
    max_body_bytes: Option<u64>, max_response_bytes: Option<u64>, uniform_quota: Option<UniformQuota>,
    pre_rate: Option<Shared<RateLimiter>>, pre_gcra: Option<Shared<GcraLimiter>>,
    post_rate: Option<Shared<RateLimiter>>, token_bucket: Option<Shared<TokenBucketLimiter>>,
    #[cfg(feature = "resilience")]
    error_chain: crate::request_hooks::ErrorRecoveryChain,
    window_limiter: Option<Shared<SlidingWindowLimiter>>, auth: Option<Box<dyn AuthHook>>, guard: Option<Box<dyn RouteGuard>>,
    named_guards: BTreeMap<String, Arc<dyn RouteGuard>>,
    exception_filters: Vec<Arc<dyn crate::interceptor::ErrorRecoverer>>,
    idempotency: Option<Shared<IdempotencyGuard>>,
    breaker: Option<Shared<TripGate>>, route_breakers: std::collections::BTreeMap<String, Shared<TripGate>>, bulkhead: Option<Shared<Bulkhead>>, breaker_probe: Option<quota_headers::BreakerProbeGuard>,
    breaker_observer: Option<Arc<dyn orion_resilience::BreakerObserver>>,
    shedder: Option<LoadShedder>,
    bruteforce: Option<Shared<BruteForceProtector>>,
    retry: Option<RetryPolicy>,
    failure_policy: FailurePolicy,
    timeout_ms: Option<u64>, request_scope: Option<Arc<crate::scoped_providers::ScopedProviderRegistry>>, rate_key_resolver: Option<crate::shared::RateKeyResolver>, rate_key_path_resolver: Option<crate::shared::RateKeyPathResolver>,
    pub(crate) route_table: Option<RouteTable>,
    features: BTreeSet<String>,
    feature_checker: Option<FeatureChecker>,
    chain: Option<StageChain>,
    chain_valid: bool,
    hooks: Vec<Box<dyn StageHook>>,
    lifecycle_hooks: Option<std::sync::Arc<HookRegistry>>,
    guard_denied_flag: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    interceptors: Vec<Arc<dyn crate::interceptor::InvocationInterceptor>>,
    route_interceptors: Vec<(String, Arc<dyn crate::interceptor::InvocationInterceptor>)>,
    stages: Vec<PipelineStage>,
    keepalive: HttpKeepAliveBuffer,
    csrf_cookie_mode: Option<orion_security::CsrfCookieMode>, subject_slot: Option<Arc<std::sync::Mutex<Option<String>>>>,
    dynamic_etag: bool,
    outcome_metrics: bool,
}
impl Default for Pipeline {
    fn default() -> Self {
        Self {
            allowed_hosts: None,
            allowed_origins: None,
            skip_paths: Vec::new(),
            max_body_bytes: None, max_response_bytes: None, uniform_quota: None,
            pre_rate: None, pre_gcra: None,
            post_rate: None,
            token_bucket: None,
            #[cfg(feature = "resilience")]
            error_chain: crate::request_hooks::ErrorRecoveryChain::new(),
            window_limiter: None,
            auth: None, guard: None,
            named_guards: BTreeMap::new(),
            exception_filters: Vec::new(),
            idempotency: None,
            breaker: None, breaker_probe: None,
            route_breakers: std::collections::BTreeMap::new(), breaker_observer: None,
            bulkhead: None,
            shedder: None,
            bruteforce: None,
            retry: None,
            failure_policy: FailurePolicy::FailClosed,
            timeout_ms: None, request_scope: None, rate_key_resolver: None, rate_key_path_resolver: None,
            route_table: None,
            features: BTreeSet::new(),
            feature_checker: None,
            chain: None,
            chain_valid: true,
            hooks: Vec::new(),
            lifecycle_hooks: None,
            guard_denied_flag: None,
            interceptors: Vec::new(),
            route_interceptors: Vec::new(),
            stages: Vec::new(),
            keepalive: HttpKeepAliveBuffer::new(),
            csrf_cookie_mode: None, subject_slot: None,
            dynamic_etag: false,
            outcome_metrics: false,
        }
    }
}
impl std::fmt::Debug for Pipeline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pipeline")
            .field("stages_executed", &self.stages.len())
            .field("skip_paths", &self.skip_paths.len())
            .finish_non_exhaustive()
    }
}
/// Ingress resolution: canonical path, skip flag, matched route and optional preflight.
type ResolvedRequest = (
    String,
    bool,
    Option<(String, RoutePolicy)>,
    Option<OperationOutput>,
);
/// Precomputed idempotency identity: body fingerprint plus canonical key.
struct IdempotencyContext {
    fingerprint: [u8; 32],
    key: String,
}
impl Pipeline {
    /// Creates an empty pipeline with neutral defaults.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
    /// Adds a trusted `Host` policy for stage 1.
    #[must_use]
    pub fn with_allowed_hosts(mut self, hosts: AllowedHosts) -> Self { self.allowed_hosts = Some(hosts); self }
    /// Restricts `Origin` values accepted at the edge.
    #[must_use]
    pub fn with_allowed_origins(mut self, origins: Vec<String>) -> Self { self.allowed_origins = Some(origins); self }
    /// Applies a declarative runtime chain: stage presence, order and bypasses.
    #[must_use]
    pub fn with_chain(mut self, chain: &StageChain) -> Self {
        self.chain_valid = chain.validate().is_ok(); self.skip_paths = chain.skip_paths().to_vec(); self.chain = Some(chain.clone()); self
    }
    /// Registers behavior for a custom stage inserted into the chain.
    #[must_use]
    pub fn with_stage_hook(mut self, hook: Box<dyn StageHook>) -> Self { self.hooks.push(hook); self }
    /// Registers one onion call interceptor around handler invocation.
    /// Pre-handler failures become outcomes flowing through `after` phases and egress hooks like handler errors.
    #[must_use]
    pub fn with_interceptor(mut self, interceptor: Arc<dyn crate::interceptor::InvocationInterceptor>) -> Self { self.interceptors.push(interceptor); self }
    pub(super) fn allows(&self, stage: &str) -> bool {
        self.chain
            .as_ref()
            .is_none_or(|chain| chain.contains(stage))
    }
    pub(super) fn run_stage_hooks(
        &self,
        stage: &str,
        ctx: &CallContext,
        executed: &mut BTreeSet<String>,
    ) -> Result<Option<OperationOutput>, DomainError> {
        let status = match self.chain.as_ref() {
            Some(chain) => run_hooks_before(chain, &self.hooks, stage, ctx, executed)?,
            None => None,
        };
        Ok(status.map(|status| OperationOutput { status, payload: Vec::new(), metadata: BTreeMap::new() }))
    }
    fn run_remaining(
        &self,
        ctx: &CallContext,
        executed: &mut BTreeSet<String>,
    ) -> Result<Option<OperationOutput>, DomainError> {
        let status = match self.chain.as_ref() {
            Some(chain) => run_remaining_hooks(chain, &self.hooks, ctx, executed)?,
            None => None,
        };
        Ok(status.map(|status| OperationOutput { status, payload: Vec::new(), metadata: BTreeMap::new() }))
    }
    /// Adds a path prefix that bypasses authentication and quota stages.
    #[must_use]
    pub fn with_skip_path(mut self, path: impl Into<String>) -> Self {
        let prefix = path.into();
        if prefix.starts_with('/') {
            self.skip_paths.push(prefix);
        }
        self
    }
    /// Sets the maximum accepted request body in bytes.
    #[must_use]
    pub const fn with_max_body_bytes(mut self, max: u64) -> Self { self.max_body_bytes = Some(max); self }
    /// Sets the maximum response payload size in bytes (`MaxResponseBytes`).
    #[must_use]
    pub const fn with_max_response_bytes(mut self, max: u64) -> Self { self.max_response_bytes = Some(max); self }
    /// Returns the effective `MaxResponseBytes` ceiling configured on this pipeline, if any.
    #[must_use]
    pub fn effective_max_response_bytes(&self) -> Option<u64> {
        match (self.max_response_bytes, self.uniform_quota.as_ref().map(|q| q.max_response_bytes())) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        }
    }
    /// Sets the pre-authentication quota for stage 3.
    #[must_use]
    pub fn with_pre_rate_limit(mut self, limiter: RateLimiter) -> Self { self.pre_rate = Some(Shared::Owned(limiter)); self }
    /// Sets the pre-authentication quota from a listener-wide shared slot.
    #[must_use]
    pub fn with_shared_pre_rate_limit(mut self, limiter: Shared<RateLimiter>) -> Self { self.pre_rate = Some(limiter); self }
    /// Sets the GCRA pre-authentication quota for stage 3 (owned or shared slot).
    #[must_use]
    pub fn with_pre_gcra_limit(mut self, limiter: GcraLimiter) -> Self { self.pre_gcra = Some(Shared::Owned(limiter)); self }
    /// Sets the GCRA pre-authentication quota from a listener-wide shared slot (see [`Self::with_pre_gcra_limit`]).
    #[must_use]
    pub fn with_shared_pre_gcra_limit(mut self, limiter: Shared<GcraLimiter>) -> Self { self.pre_gcra = Some(limiter); self }
    /// Sets the post-authentication quota for stage 4.
    #[must_use]
    pub fn with_post_rate_limit(mut self, limiter: RateLimiter) -> Self { self.post_rate = Some(Shared::Owned(limiter)); self }
    /// Sets the authentication hook for stage 3.
    #[must_use]
    pub fn with_auth(mut self, auth: Box<dyn AuthHook>) -> Self { self.auth = Some(auth); self }
    /// Registers one exception filter (outermost error recovery).
    #[must_use]
    pub fn with_exception_filter(mut self, filter: Arc<dyn crate::interceptor::ErrorRecoverer>) -> Self { self.exception_filters.push(filter); self }
    /// Sets the idempotency guard for stages 5 and 6.
    #[must_use]
    pub fn with_idempotency(mut self, guard: IdempotencyGuard) -> Self { self.idempotency = Some(Shared::Shared(Arc::new(std::sync::Mutex::new(guard)))); self }
    /// Sets the circuit breaker for stage 6.
    #[must_use]
    pub fn with_breaker(mut self, breaker: TripGate) -> Self { self.breaker = Some(Shared::Shared(std::sync::Arc::new(std::sync::Mutex::new(breaker)))); self }
    /// Installs an opt-in circuit breaker keyed by route prefix instead of the global breaker.
    #[must_use]
    pub fn with_route_breaker(mut self, template: impl Into<String>, breaker: TripGate) -> Self { self.route_breakers.insert(template.into(), Shared::Shared(std::sync::Arc::new(std::sync::Mutex::new(breaker)))); self }
    /// Attaches a [`BreakerObserver`](orion_resilience::BreakerObserver) to observe breaker transitions.
    #[must_use]
    pub fn with_breaker_observer(mut self, observer: Arc<dyn orion_resilience::BreakerObserver>) -> Self { self.breaker_observer = Some(observer); self }
    /// Sets the concurrency bulkhead for stage 6.
    #[must_use]
    pub fn with_bulkhead(mut self, bulkhead: Bulkhead) -> Self { self.bulkhead = Some(Shared::Owned(bulkhead)); self }
    /// Sets the load shedder checked before acquiring a bulkhead slot.
    #[must_use]
    pub fn with_load_shedder(mut self, shedder: LoadShedder) -> Self { self.shedder = Some(shedder); self }
    /// Sets the brute-force protector consulted around authentication.
    #[must_use]
    pub fn with_brute_force(mut self, protector: BruteForceProtector) -> Self { self.bruteforce = Some(Shared::Owned(protector)); self }
    /// Installs listener-wide guards from a shared bundle, overriding owned ones.
    ///
    /// Entries the bundle leaves empty keep the pipeline's own guards, so a
    /// default bundle changes nothing.
    #[must_use]
    pub fn with_shared_bundle(mut self, bundle: &SharedGuards) -> Self {
        if let Some(shared) = bundle.pre_rate_limiter() {
            self.pre_rate = Some(shared);
        }
        if let Some(shared) = bundle.pre_gcra_limiter() { self.pre_gcra = Some(shared); }
        if let Some(shared) = bundle.post_rate_limiter() {
            self.post_rate = Some(shared);
        }
        if let Some(shared) = bundle.token_bucket_limiter() {
            self.token_bucket = Some(shared);
        }
        if let Some(shared) = bundle.sliding_window_limiter() {
            self.window_limiter = Some(shared);
        }
        if let Some(shared) = bundle.idempotency_guard() {
            self.idempotency = Some(shared);
        }
        if let Some(shared) = bundle.circuit_breaker() {
            self.breaker = Some(shared);
        }
        for (template, shared) in bundle.route_breakers() { self.route_breakers.entry(template).or_insert(Shared::Shared(shared)); }
        if let Some(shared) = bundle.concurrency_bulkhead() {
            self.bulkhead = Some(shared);
        }
        if let Some(resolver) = bundle.rate_key_resolver() {
            self.rate_key_resolver = Some(resolver);
        }
        if let Some(resolver) = bundle.rate_key_path_resolver() {
            self.rate_key_path_resolver = Some(resolver);
        }
        if let Some(shared) = bundle.brute_force_protector() {
            self.bruteforce = Some(shared);
        }
        self
    }
    /// Sets the retry policy for failed handler invocations.
    #[must_use]
    pub fn with_retry(mut self, retry: RetryPolicy) -> Self { self.retry = Some(retry); self }
    /// Sets the failure policy gating retries when the breaker is open.
    #[must_use]
    pub fn with_failure_policy(mut self, policy: FailurePolicy) -> Self { self.failure_policy = policy; self }
    /// Sets the default upstream timeout in milliseconds.
    #[must_use]
    pub const fn with_timeout_ms(mut self, timeout_ms: u64) -> Self { self.timeout_ms = Some(timeout_ms); self }
    /// Sets the route table resolving per-route policies.
    #[must_use]
    pub fn with_route_table(mut self, table: RouteTable) -> Self {
        self.route_table = Some(table);
        self
    }
    /// Enables the named features checked by route `flag_gate`s.
    #[must_use]
    pub fn with_features(mut self, features: &[&str]) -> Self { self.features.extend(features.iter().map(|flag| String::from(*flag))); self }
    /// Installs a dynamic live feature checker (e.g. bound to [`crate::FlagGateGuard`]) for route gates.
    #[must_use]
    pub fn with_feature_checker(mut self, checker: FeatureChecker) -> Self { self.feature_checker = Some(checker); self }
    /// Binds a live reloadable [`crate::FlagGateGuard`] directly to route `flag_gate` checks.
    #[cfg(feature = "toml-config")]
    #[must_use]
    pub fn with_flag_gate_guard(
        self,
        gate: Arc<crate::config_reload::FlagGateGuard>,
    ) -> Self {
        self.with_feature_checker(Arc::new(move |feature| gate.is_enabled(feature)))
    }
    /// Returns the stages executed by the most recent invocation.
    pub fn stages(&self) -> &[PipelineStage] {
        &self.stages
    }
    /// Returns the connection-scoped keep-alive buffer.
    #[must_use]
    pub const fn keepalive(&self) -> &HttpKeepAliveBuffer { &self.keepalive }
    /// Returns the keep-alive buffer for feeding the next request on this connection.
    #[must_use]
    pub const fn keepalive_mut(&mut self) -> &mut HttpKeepAliveBuffer { &mut self.keepalive }
    /// Installs a preconfigured keep-alive buffer on the pipeline.
    #[must_use]
    pub fn with_keepalive(mut self, buffer: HttpKeepAliveBuffer) -> Self { self.keepalive = buffer; self }
    /// Enables opt-in CSRF double-submit cookie issuance on safe requests and rotation on mutations.
    #[must_use]
    pub const fn with_csrf_cookie_issuance(mut self, mode: orion_security::CsrfCookieMode) -> Self { self.csrf_cookie_mode = Some(mode); self }
    /// Records RED outcome counters at the `invoke` exit (opt-in).
    ///
    /// Off by default so the hot path pays no counter updates unless a
    /// metrics consumer wants them; the application builder enables this
    /// when a metrics surface is configured. Direct `Pipeline` users
    /// (and custom factories that never call this) previously recorded
    /// outcomes unconditionally and must now opt in explicitly.
    #[must_use]
    pub const fn with_outcome_metrics(mut self) -> Self { self.outcome_metrics = true; self }
    /// Returns whether RED outcome recording is enabled for this pipeline.
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn outcome_metrics_enabled(&self) -> bool { self.outcome_metrics }
    /// Enables weak dynamic `ETag` on 200 GET/HEAD without one; matching `If-None-Match` answers 304.
    #[must_use]
    pub const fn with_dynamic_etag(mut self) -> Self { self.dynamic_etag = true; self }
    /// Attaches request-scoped providers resolved once per call correlation.
    #[must_use]
    pub fn with_request_scope(mut self, registry: Arc<crate::scoped_providers::ScopedProviderRegistry>) -> Self { self.request_scope = Some(registry); self }
    pub(crate) fn with_request_scope_opt(mut self, registry: Option<Arc<crate::scoped_providers::ScopedProviderRegistry>>) -> Self { if let Some(registry) = registry { self.request_scope = Some(registry); } self }
    /// Installs a consumer rate-limit key resolver for this pipeline.
    #[must_use]
    pub fn with_rate_key_resolver(mut self, resolver: impl Fn(&orion_contracts::CallContext, &std::collections::BTreeMap<String, String>) -> Option<String> + Send + Sync + 'static) -> Self { self.rate_key_resolver = Some(Arc::new(resolver)); self }
    /// Installs a consumer rate-limit key resolver receiving `(ctx, headers, path)`.
    #[must_use]
    pub fn with_rate_key_path_resolver(mut self, resolver: impl Fn(&orion_contracts::CallContext, &std::collections::BTreeMap<String, String>, &str) -> Option<String> + Send + Sync + 'static) -> Self { self.rate_key_path_resolver = Some(Arc::new(resolver)); self }
    /// Registers an interceptor scoped to request paths matching `prefix`.
    #[must_use]
    pub fn with_route_interceptor(mut self, prefix: impl Into<String>, interceptor: Arc<dyn crate::interceptor::InvocationInterceptor>) -> Self { self.route_interceptors.push((prefix.into(), interceptor)); self }
    pub(crate) fn with_subject_slot(mut self, slot: Option<Arc<std::sync::Mutex<Option<String>>>>) -> Self { self.subject_slot = slot; self }
    /// Runs all seven stages and returns the operation output.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when any stage short-circuits or the operation
    /// fails. Server-side messages are reduced to the stable code in stage 7.
    pub async fn invoke(&mut self, req: PipelineRequest<'_>) -> Result<OperationOutput, DomainError> {
        let started = std::time::Instant::now();
        let max_resp = self.effective_max_response_bytes();
        let result = match (self.invoke_inner(req).await, max_resp) {
            (Ok(out), Some(cap)) if u64::try_from(out.payload.len()).unwrap_or(u64::MAX) > cap => {
                Err(DomainError::new(
                    ErrorKind::PayloadTooLarge,
                    "RESPONSE_CEILING_EXCEEDED",
                    "response exceeded MaxResponseBytes",
                ))
            }
            (res, _) => res,
        };
        let status = result.as_ref().map_or_else(|err| err.kind().http_status(), |out| out.status);
        if self.outcome_metrics {
            crate::access_log::record_http_outcome(status, started);
        }
        result
    }
    async fn invoke_inner(&mut self, mut req: PipelineRequest<'_>) -> Result<OperationOutput, DomainError> {
        let _scope_guard = self.request_scope.as_ref().map(|registry| registry.scope_guard(req.ctx()));
        self.stages.clear();
        self.ensure_valid_chain()?;
        let now_ms = now_millis();
        if req.ctx().cancellation().is_cancelled() { return Err(cancelled()); }
        if let Some(minimal) = self.invoke_minimal(&mut req, now_ms).await { return minimal; }
        let mut executed_hooks = BTreeSet::new();
        let (_canonical, skip, route, preflight) = match self.resolve_request(&req) {
            Ok(resolved) => resolved,
            Err(err) => return self.recover_pre_handler(&req, None, now_ms, err).await,
        };
        if let Some(output) = preflight { return Ok(output); }
        let rv = route.as_ref().map(|(pattern, policy)| (pattern.as_ref(), policy));
        let auth_skip = if skip {
            pre_filter::AuthSkip::Bypass
        } else {
            pre_filter::AuthSkip::Enforce
        };
        let (subject_owned, effective_ctx, idem, mut lease_guard) =
            match self.run_pre_handler(&req, rv, auth_skip, now_ms, &mut executed_hooks) {
                Ok(pre_filter::PreHandlerOutcome::Early(output)) => return Ok(output),
                Ok(pre_filter::PreHandlerOutcome::PostAuthErr { effective_ctx, error }) => {
                    let eff_req = req.with_ctx(&effective_ctx);
                    return self.recover_pre_handler(&eff_req, rv, now_ms, error).await;
                }
                Ok(pre_filter::PreHandlerOutcome::Proceed {
                    subject_owned,
                    effective_ctx,
                    idem,
                    lease_guard,
                }) => (subject_owned, effective_ctx, idem, lease_guard),
                Err(err) => return self.recover_pre_handler(&req, rv, now_ms, err).await,
            };
        let mut eff_req = req.with_ctx_owned(&effective_ctx);
        let subject = subject_owned.as_deref();
        let budget = dispatch_budget::dispatch_budget(rv, self.failure_policy, self.timeout_ms);
        let outcome = self
            .run_intercepted_handler(&mut eff_req, subject, now_ms, budget)
            .await;
        // Filters see only the translated (redacted) error.
        let mut outcome = self.translate(outcome);
        self.apply_exception_filters(&eff_req, &mut outcome).await;
        // Resolve the idempotency lease against the post-interceptor
        // outcome before any egress early return can abandon it.
        match &outcome {
            Ok(o) => self.complete_idempotency(&idem.key, &idem.fingerprint, o, now_ms), Err(_) => self.release_idempotency(&idem.key),
        }
        if let Some(ref mut lease) = lease_guard { lease.disarm(); }
        if self.allows("egress") {
            if let Some(output) = self.run_stage_hooks("egress", eff_req.ctx(), &mut executed_hooks)? {
                return self.finish_early(&eff_req, rv, output, now_ms);
            }
            self.stages.push(PipelineStage::Egress);
        }
        if let Some(early) = self.run_remaining(eff_req.ctx(), &mut executed_hooks)? {
            return self.finish_early(&eff_req, rv, early, now_ms);
        }
        // Outcome RED metrics and HTTP error counters are recorded once at the single `invoke` exit.
        let output = match self.translate(outcome) {
            Ok(output) => output,
            Err(error) => return self.finish_chained(rv, error),
        };
        self.finish_output(&eff_req, rv, output)
    }
}
