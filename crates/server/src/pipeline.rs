//! Canonical seven-stage operation pipeline with typed short-circuit semantics, mirroring
//! the fixed `orion-runtime` order: edge validation, canonical routing, route-aware policies
//! and authentication, authorization and quotas, extractors, resilience plus dispatch, and
//! safe error translation.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use self::stages::{cancelled, now_millis};
use orion_contracts::{CallContext, DomainError, ErrorKind, OperationOutput};
use orion_resilience::{BruteForceProtector, Bulkhead, TripGate, FailurePolicy, GcraLimiter, IdempotencyGuard, LoadShedder, RateLimiter, RetryPolicy, SlidingWindowLimiter, TokenBucketLimiter};
use orion_runtime::{HookRegistry, PipelineStage, StageChain};
use orion_security::AllowedHosts;
use crate::pipeline_hooks::{StageHook, run_hooks_before, run_remaining_hooks};
use crate::route_policies::{RoutePolicy, RouteTable};
use crate::shared::{Shared, SharedGuards};
pub use crate::pipeline_request::PipelineRequest;
use crate::transport_quotas::UniformQuota;
#[path = "pipeline/builders_impl.rs"]
mod builders_impl;
mod csrf_stage;
mod stages;
#[path = "pipeline/idempotency_claim.rs"]
mod idempotency_claim;
mod quotas;
pub use quotas::{QuotaRefundPolicy, RateLimitHeaderMode};
pub(crate) mod quota_headers;
mod error_chain;
mod dispatch_budget;
mod invoke;
mod participants;
pub(crate) use participants::Participant;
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
pub use identity::{AuthIdentity, CredentialTransport};
#[path = "pipeline/auth_hook.rs"]
mod auth_hook;
pub use auth_hook::AuthHook;

/// Shared live feature-flag evaluator used by route gates.
type FeatureChecker = Arc<dyn Fn(&str) -> bool + Send + Sync>;
/// Whether panics caught by the pipeline boundary are reported to a log sink (no stable codes leak).
#[derive(Clone)]
#[non_exhaustive]
pub enum PanicReporting {
    /// Panics convert to the fixed 500 silently (default, unchanged).
    Silent,
    /// Panics additionally emit one line per panic to the given sink.
    LogToSink(std::sync::Arc<dyn orion_contracts::LogSink>),
}

impl std::fmt::Debug for PanicReporting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Silent => f.write_str("PanicReporting::Silent"),
            Self::LogToSink(_) => f.write_str("PanicReporting::LogToSink(..)"),
        }
    }
}

/// Builder-level panic reporting switch ([`AppBuilder::with_panic_reporting`]).
///
/// [`AppBuilder::with_panic_reporting`]: crate::AppBuilder::with_panic_reporting
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum PanicReportingMode {
    /// No panic reporting (default, unchanged).
    #[default]
    Silent,
    /// Report panics to the application logger sink when one is configured;
    /// without a logger this stays silent.
    LogToSink,
}

/// Whether interceptor chains are skipped for unmatched requests (CORS preflight exempt); default off.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum BypassUnmatchedRequests {
    /// Interceptors run for every request (default).
    #[default]
    Off,
    /// Unmatched requests bypass interceptor chains entirely.
    On,
}

/// Whole-response error renderer: `Some(output)` replaces the error outcome.
pub type ErrorRendererFn = Arc<dyn Fn(&CallContext, &DomainError) -> Option<OperationOutput> + Send + Sync>;

/// Seven-stage pipeline composed from Sans-IO policies and the operation port.
#[expect(clippy::struct_excessive_bools, reason = "independent stage toggles on a wide pipeline struct")]
pub struct Pipeline {
    allowed_hosts: Option<AllowedHosts>, allowed_origins: Option<Vec<String>>, skip_paths: Vec<String>, skip_rules: Vec<orion_runtime::SkipRule>,
    max_body_bytes: Option<u64>, max_response_bytes: Option<u64>, uniform_quota: Option<UniformQuota>,
    pre_rate: Option<Shared<RateLimiter>>, pre_gcra: Option<Shared<GcraLimiter>>, rate_limit_header_mode: RateLimitHeaderMode, quota_refund_policy: QuotaRefundPolicy, quota_grants: quotas::QuotaGrants,
    post_rate: Option<Shared<RateLimiter>>, token_bucket: Option<Shared<TokenBucketLimiter>>,
    #[cfg(feature = "resilience")]
    error_chain: crate::request_hooks::ErrorRecoveryChain,
    window_limiter: Option<Shared<SlidingWindowLimiter>>, auth: Option<Box<dyn AuthHook>>,
    participants: Vec<Participant>,
    error_renderer: Option<ErrorRendererFn>, json_codec: Option<Arc<dyn orion_codec::JsonCodec>>, default_layout: Option<String>,
    idempotency: Option<Shared<IdempotencyGuard>>, idempotency_key_max_bytes: usize,
    breaker: Option<Shared<TripGate>>, route_breakers: std::collections::BTreeMap<String, Shared<TripGate>>, bulkhead: Option<Shared<Bulkhead>>, breaker_probe: Option<quota_headers::BreakerProbeGuard>,
    breaker_observer: Option<Arc<dyn orion_resilience::BreakerObserver>>,
    shedder: Option<LoadShedder>,
    bruteforce: Option<Shared<BruteForceProtector>>,
    retry: Option<RetryPolicy>,
    retry_predicate: Option<orion_resilience::RetryPredicateFn>,
    failure_policy: FailurePolicy,
    timeout_ms: Option<u64>, request_scope: Option<Arc<crate::scoped_providers::ScopedProviderRegistry>>, rate_key_resolver: Option<crate::shared::RateKeyResolver>, rate_key_path_resolver: Option<crate::shared::RateKeyPathResolver>, app_state: Option<Arc<crate::state::AppState>>,
    pub(crate) route_table: Option<RouteTable>,
    features: BTreeSet<String>,
    feature_checker: Option<FeatureChecker>,
    chain: Option<StageChain>,
    chain_valid: bool,
    hooks: Vec<Box<dyn StageHook>>,
    lifecycle_hooks: Option<std::sync::Arc<HookRegistry>>,
    access_refused_flag: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    stages: Vec<PipelineStage>,
    keepalive: HttpKeepAliveBuffer,
    csrf_cookie_mode: Option<orion_security::CsrfCookieMode>, csrf_signing_key: Option<[u8; 32]>, csrf_unsigned_opt_out: bool, csrf_token_ttl_secs: u64, csrf_same_site: orion_security::CsrfSameSite, subject_slot: Option<Arc<std::sync::Mutex<Option<String>>>>, query_credential_slot: Option<Arc<std::sync::atomic::AtomicBool>>, identity_transport: CredentialTransport, panic_reporting: PanicReporting, auth_challenge_mode: crate::route_policies::AuthChallengeMode,
    dynamic_etag: bool, outcome_metrics: bool, bypass_unmatched_requests: BypassUnmatchedRequests,
}
impl Default for Pipeline {
    fn default() -> Self {
        Self {
            allowed_hosts: None, allowed_origins: None,
            skip_paths: Vec::new(), skip_rules: Vec::new(),
            max_body_bytes: None, max_response_bytes: None, uniform_quota: None,
            pre_rate: None, pre_gcra: None, rate_limit_header_mode: RateLimitHeaderMode::RejectionOnly, quota_refund_policy: QuotaRefundPolicy::ServerErrorOnly, quota_grants: quotas::QuotaGrants::default(),
            post_rate: None, token_bucket: None,
            #[cfg(feature = "resilience")]
            error_chain: crate::request_hooks::ErrorRecoveryChain::new(),
            window_limiter: None,
            auth: None,
            participants: Vec::new(),
            error_renderer: None, json_codec: None, default_layout: None,
            idempotency: None, idempotency_key_max_bytes: crate::idempotency::MAX_KEY_BYTES, breaker: None, breaker_probe: None,
            route_breakers: std::collections::BTreeMap::new(), breaker_observer: None,
            bulkhead: None, shedder: None, bruteforce: None, retry: None, retry_predicate: None,
            failure_policy: FailurePolicy::FailClosed,
            timeout_ms: None, request_scope: None, rate_key_resolver: None, rate_key_path_resolver: None, app_state: None,
            route_table: None, features: BTreeSet::new(), feature_checker: None, chain: None, chain_valid: true,
            hooks: Vec::new(), lifecycle_hooks: None, access_refused_flag: None, stages: Vec::new(),
            keepalive: HttpKeepAliveBuffer::new(),
            csrf_cookie_mode: None, csrf_signing_key: None, csrf_unsigned_opt_out: false, csrf_token_ttl_secs: orion_security::CSRF_TOKEN_TTL_SECS, csrf_same_site: orion_security::CsrfSameSite::Strict, subject_slot: None, query_credential_slot: None, identity_transport: CredentialTransport::Header, panic_reporting: PanicReporting::Silent, auth_challenge_mode: crate::route_policies::AuthChallengeMode::PresentedBasicOnly,
            dynamic_etag: false, bypass_unmatched_requests: BypassUnmatchedRequests::Off, outcome_metrics: false,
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
/// Ingress resolution: canonical path, skipped stages, matched route and optional preflight.
type ResolvedRequest = (
    String,
    Vec<orion_runtime::SkipStage>,
    Option<(String, RoutePolicy)>,
    Option<OperationOutput>,
);
/// Precomputed idempotency identity: body fingerprint plus canonical key.
struct IdempotencyContext {
    fingerprint: [u8; 32], key: String,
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
        self.chain_valid = chain.validate().is_ok(); self.skip_paths = chain.skip_paths().to_vec(); self.skip_rules = chain.skip_rules().to_vec(); self.chain = Some(chain.clone()); self
    }
    /// Registers behavior for a custom stage inserted into the chain.
    #[must_use]
    pub fn with_stage_hook(mut self, hook: Box<dyn StageHook>) -> Self { self.hooks.push(hook); self }
    /// Registers one onion call interceptor around handler invocation.
    /// Pre-handler failures become outcomes flowing through `after` phases and egress hooks like handler errors.
    #[must_use]
    pub fn with_interceptor(mut self, interceptor: Arc<dyn crate::interceptor::InvocationInterceptor>) -> Self { self.register_participant(Participant::Interceptor(interceptor)); self }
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
    /// Sets the maximum accepted request body in bytes (`0` = unlimited at every layer).
    #[must_use]
    pub const fn with_max_body_bytes(mut self, max: u64) -> Self { self.max_body_bytes = Some(if max == 0 { u64::MAX } else { max }); self }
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
    /// Registers one error recoverer; later registrations are consulted first.
    #[must_use]
    pub fn with_error_recoverer(mut self, recoverer: Arc<dyn crate::interceptor::ErrorRecoverer>) -> Self { self.register_participant(Participant::ErrorRecoverer(recoverer)); self }
    /// Installs a whole-response error renderer consulted after error recoverers.
    #[must_use]
    pub fn with_error_renderer(mut self, renderer: ErrorRendererFn) -> Self { self.error_renderer = Some(renderer); self }
    /// Installs a pluggable body validator run before the handler (opt-in).
    #[must_use]
    pub fn with_body_checker(mut self, validator: Arc<dyn crate::interceptor::BodyChecker>) -> Self { self.register_participant(Participant::BodyChecker(validator)); self }
    /// Installs a pluggable JSON codec for body-schema parsing (opt-in).
    #[must_use]
    pub fn with_json_codec(mut self, codec: Arc<dyn orion_codec::JsonCodec>) -> Self { self.json_codec = Some(codec); self }
    /// Sets the default template layout applied when a view call passes none.
    #[must_use]
    pub fn with_default_layout(mut self, layout: impl Into<String>) -> Self { self.default_layout = Some(layout.into()); self }
    /// Sets the idempotency guard for stages 5 and 6.
    #[must_use]
    pub fn with_idempotency(mut self, guard: IdempotencyGuard) -> Self { self.idempotency = Some(Shared::Shared(Arc::new(std::sync::Mutex::new(guard)))); self }
    /// Sets the maximum accepted idempotency key length in bytes (default 256).
    #[must_use] pub const fn with_idempotency_key_max_bytes(mut self, max_key_bytes: usize) -> Self { self.idempotency_key_max_bytes = max_key_bytes; self }
    /// Installs the application state bag exposed to stages and handlers (opt-in).
    #[must_use]
    pub fn with_app_state(mut self, state: Arc<crate::state::AppState>) -> Self { self.app_state = Some(state); self }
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
    /// Sets the predicate consulted on handler failure signals before retrying.
    #[must_use]
    pub fn with_retry_predicate(mut self, predicate: orion_resilience::RetryPredicateFn) -> Self { self.retry_predicate = Some(predicate); self }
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
    /// Runs all seven stages and returns the operation output.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when any stage short-circuits or the operation
    /// fails. Server-side messages are reduced to the stable code in stage 7.
    pub async fn invoke(&mut self, req: PipelineRequest<'_>) -> Result<OperationOutput, DomainError> {
        let req = match (&req.app_state(), &self.app_state) { (None, Some(state)) => req.with_app_state(Arc::clone(state)), _ => req };
        let enhanced_ctx_storage;
        let existing_extensions = req.ctx().extension_state::<crate::state::DispatchExtensions>();
        let needs_merge = (self.app_state.is_some() && existing_extensions.as_ref().and_then(|e| e.app_state.clone()).is_none()) || (self.json_codec.is_some() && existing_extensions.as_ref().and_then(|e| e.json_codec.clone()).is_none()) || (self.default_layout.is_some() && existing_extensions.as_ref().is_none_or(|e| e.default_layout.is_none()));
        let req = if needs_merge {
            let merged = crate::state::DispatchExtensions { app_state: existing_extensions.as_ref().and_then(|e| e.app_state.clone()).or_else(|| self.app_state.clone()), namespaced_state: existing_extensions.as_ref().and_then(|e| e.namespaced_state.clone()).or_else(|| req.namespaced_state()), json_codec: existing_extensions.as_ref().and_then(|e| e.json_codec.clone()).or_else(|| self.json_codec.clone().map(crate::state::JsonCodecHandle)), max_ranges: existing_extensions.as_ref().map_or(0, |e| e.max_ranges), default_layout: existing_extensions.as_ref().and_then(|e| e.default_layout.clone()).or_else(|| self.default_layout.clone()) };
            let erased: Arc<dyn std::any::Any + Send + Sync> = Arc::new(merged);
            enhanced_ctx_storage = req.ctx().clone().with_extension_state(erased);
            req.with_ctx_owned(&enhanced_ctx_storage)
        } else { req };
        self.quota_grants = quotas::QuotaGrants::default();
        let started = std::time::Instant::now();
        let max_resp = self.effective_max_response_bytes();
        let call_ctx = req.ctx();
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
        let result = match result { Err(error) if !call_ctx.cancellation().is_cancelled() => match &self.error_renderer { Some(renderer) => match renderer(call_ctx, &error) { Some(output) if max_resp.is_none_or(|cap| u64::try_from(output.payload.len()).unwrap_or(u64::MAX) <= cap) => Ok(output), Some(_) => Err(DomainError::new(ErrorKind::PayloadTooLarge, "RESPONSE_CEILING_EXCEEDED", "response exceeded MaxResponseBytes")), None => Err(error) }, None => Err(error) }, other => other };
        let status = result.as_ref().map_or_else(|err| err.kind().http_status(), |out| out.status);
        self.apply_quota_refund(&result);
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
        let (_canonical, skip_stages, route, preflight) = match self.resolve_request(&req) {
            Ok(resolved) => resolved,
            Err(err) => return self.recover_pre_handler(&req, None, now_ms, err).await,
        };
        if let Some(output) = preflight { return Ok(output); }
        let rv = route.as_ref().map(|(pattern, policy)| (pattern.as_ref(), policy));
        let (subject_owned, effective_ctx, idem, mut lease_guard) =
            match self.run_pre_handler(&req, rv, &skip_stages, now_ms, &mut executed_hooks).await {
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
        self.apply_error_recoverers(&eff_req, &mut outcome).await;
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
