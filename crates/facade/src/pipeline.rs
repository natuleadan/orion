//! Canonical seven-stage operation pipeline with typed short-circuit semantics.
//!
//! Stages mirror the fixed order declared by `orion-runtime`: edge validation,
//! canonical routing, route-aware policies and authentication, authorization
//! and post-auth quotas, extractors with a raw-body digest, resilience plus
//! application dispatch, and error translation with safe output.
use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};
use orion_contracts::{CallContext, DomainError, ErrorKind, OperationOutput};
use orion_resilience::{Bulkhead, BulkheadPermit, CallOutcome, TripGate, IdempotencyGuard, RateLimiter};
use orion_runtime::{PipelineStage, StageChain};
use orion_security::{AllowedHosts, HeaderSanitize, canonicalize_path};
use crate::pipeline_edge::validate_edge as validate_edge_request;
use crate::pipeline_hooks::{StageHook, run_hooks_before, run_remaining_hooks};
use crate::transport_profile::has_parity_stages;
pub use crate::pipeline_request::PipelineRequest;
use orion_crypto::sha256;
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
}
/// Authorization hook used by stage 4.
pub trait RouteGuard: Send + Sync {
    /// Checks `permission` for an optional authenticated subject.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`Forbidden`) when the subject lacks permission.
    fn authorize(&self, subject: Option<&str>, permission: &str) -> Result<(), DomainError>;
}
/// Seven-stage pipeline composed from Sans-IO policies and the operation port.
pub struct Pipeline {
    allowed_hosts: Option<AllowedHosts>,
    allowed_origins: Option<Vec<String>>,
    skip_paths: Vec<String>,
    max_body_bytes: Option<u64>,
    pre_rate: Option<RateLimiter>,
    post_rate: Option<RateLimiter>,
    auth: Option<Box<dyn AuthHook>>,
    guard: Option<Box<dyn RouteGuard>>,
    idempotency: Option<IdempotencyGuard>,
    breaker: Option<TripGate>,
    bulkhead: Option<Bulkhead>,
    chain: Option<StageChain>,
    chain_valid: bool,
    hooks: Vec<Box<dyn StageHook>>,
    stages: Vec<PipelineStage>,
}
impl Default for Pipeline {
    fn default() -> Self {
        Self {
            allowed_hosts: None,
            allowed_origins: None,
            skip_paths: Vec::new(),
            max_body_bytes: None,
            pre_rate: None,
            post_rate: None,
            auth: None,
            guard: None,
            idempotency: None,
            breaker: None,
            bulkhead: None,
            chain: None,
            chain_valid: true,
            hooks: Vec::new(),
            stages: Vec::new(),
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
impl Pipeline {
    /// Creates an empty pipeline with neutral defaults.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
    /// Adds a trusted `Host` policy for stage 1.
    #[must_use]
    pub fn with_allowed_hosts(mut self, hosts: AllowedHosts) -> Self {
        self.allowed_hosts = Some(hosts);
        self
    }
    /// Restricts `Origin` values accepted at the edge.
    #[must_use]
    pub fn with_allowed_origins(mut self, origins: Vec<String>) -> Self {
        self.allowed_origins = Some(origins);
        self
    }
    /// Applies a declarative runtime chain: stage presence, order and bypasses.
    #[must_use]
    pub fn with_chain(mut self, chain: &StageChain) -> Self {
        self.chain_valid = chain.validate().is_ok();
        self.skip_paths = chain.skip_paths().to_vec();
        self.chain = Some(chain.clone());
        self
    }
    /// Registers behavior for a custom stage inserted into the chain.
    #[must_use]
    pub fn with_stage_hook(mut self, hook: Box<dyn StageHook>) -> Self {
        self.hooks.push(hook);
        self
    }
    fn allows(&self, stage: &str) -> bool {
        self.chain
            .as_ref()
            .is_none_or(|chain| chain.contains(stage))
    }
    fn run_stage_hooks(
        &self,
        stage: &str,
        ctx: &CallContext,
        executed: &mut BTreeSet<String>,
    ) -> Result<Option<OperationOutput>, DomainError> {
        let status = match self.chain.as_ref() {
            Some(chain) => run_hooks_before(chain, &self.hooks, stage, ctx, executed)?,
            None => None,
        };
        Ok(status.map(|status| OperationOutput {
            status,
            payload: Vec::new(),
            metadata: BTreeMap::new(),
        }))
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
        Ok(status.map(|status| OperationOutput {
            status,
            payload: Vec::new(),
            metadata: BTreeMap::new(),
        }))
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
    pub const fn with_max_body_bytes(mut self, max: u64) -> Self {
        self.max_body_bytes = Some(max);
        self
    }
    /// Sets the pre-authentication quota for stage 3.
    #[must_use]
    pub fn with_pre_rate_limit(mut self, limiter: RateLimiter) -> Self {
        self.pre_rate = Some(limiter);
        self
    }
    /// Sets the post-authentication quota for stage 4.
    #[must_use]
    pub fn with_post_rate_limit(mut self, limiter: RateLimiter) -> Self {
        self.post_rate = Some(limiter);
        self
    }
    /// Sets the authentication hook for stage 3.
    #[must_use]
    pub fn with_auth(mut self, auth: Box<dyn AuthHook>) -> Self {
        self.auth = Some(auth);
        self
    }
    /// Sets the authorization hook for stage 4.
    #[must_use]
    pub fn with_guard(mut self, guard: Box<dyn RouteGuard>) -> Self {
        self.guard = Some(guard);
        self
    }
    /// Sets the idempotency guard for stages 5 and 6.
    #[must_use]
    pub fn with_idempotency(mut self, guard: IdempotencyGuard) -> Self {
        self.idempotency = Some(guard);
        self
    }
    /// Sets the circuit breaker for stage 6.
    #[must_use]
    pub fn with_breaker(mut self, breaker: TripGate) -> Self {
        self.breaker = Some(breaker);
        self
    }
    /// Sets the concurrency bulkhead for stage 6.
    #[must_use]
    pub fn with_bulkhead(mut self, bulkhead: Bulkhead) -> Self {
        self.bulkhead = Some(bulkhead);
        self
    }
    /// Returns the stages executed by the most recent invocation.
    pub fn stages(&self) -> &[PipelineStage] {
        &self.stages
    }
    /// Runs all seven stages and returns the operation output.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when any stage short-circuits or the operation
    /// fails. Server-side messages are reduced to the stable code in stage 7.
    pub async fn invoke(&mut self, req: PipelineRequest<'_>) -> Result<OperationOutput, DomainError> {
        self.stages.clear();
        self.ensure_valid_chain()?;
        let now_ms = now_millis();
        if req.ctx().cancellation().is_cancelled() {
            return Err(cancelled());
        }
        macro_rules! early {
            ($stage:expr, $pipeline:ident, $request:ident, $executed:ident) => {
                if let Some(output) =
                    $pipeline.run_stage_hooks($stage, $request.ctx(), &mut $executed)?
                {
                    return Ok(output);
                }
            };
        }
        let mut executed_hooks = BTreeSet::new();
        let canonical = canonicalize_path(req.path())?;
        let skip = self
            .skip_paths
            .iter()
            .any(|prefix| canonical.starts_with(prefix));
        let mut subject = None;
        let mut fingerprint = [0_u8; 32];
        let mut idem_key = String::new();
        if self.allows("ingress") {
            early!("ingress", self, req, executed_hooks);
            self.stages.push(PipelineStage::Ingress);
            validate_edge_request(
                &req,
                self.allowed_hosts.as_ref(),
                self.allowed_origins.as_deref(),
            )?;
        }
        if self.allows("security") {
            early!("security", self, req, executed_hooks);
            self.stages.push(PipelineStage::Security);
            self.canonicalize(req.path())?;
        }
        if self.allows("auth") {
            early!("auth", self, req, executed_hooks);
            self.stages.push(PipelineStage::Auth);
            if !skip {
                self.apply_pre_policies(&req, now_ms)?;
                subject = self.authenticate(&req)?;
            }
        }
        if self.allows("guard") {
            early!("guard", self, req, executed_hooks);
            self.stages.push(PipelineStage::AccessGate);
            if !skip {
                self.authorize_and_quota(&req, subject.as_deref(), now_ms)?;
            }
        }
        if self.allows("resilience") {
            early!("resilience", self, req, executed_hooks);
            self.stages.push(PipelineStage::Resilience);
            fingerprint = self.fingerprint(&req);
            idem_key = self.idem_key(&req, subject.as_deref(), &canonical);
            if let Some(cached) = self.claim_idempotency(&idem_key, &fingerprint, now_ms)? {
                if self.allows("egress") {
                    early!("egress", self, req, executed_hooks);
                    self.stages.push(PipelineStage::Egress);
                }
                if let Some(early) = self.run_remaining(req.ctx(), &mut executed_hooks)? {
                    return Ok(early);
                }
                return Ok(OperationOutput {
                    status: 200,
                    payload: cached,
                    metadata: BTreeMap::new(),
                });
            }
        }
        if !self.allows("handler") {
            return Err(denied(ErrorKind::Unavailable));
        }
        early!("handler", self, req, executed_hooks);
        let permit = self.acquire_concurrency()?;
        self.check_breaker(now_ms)?;
        self.stages.push(PipelineStage::Handler);
        let outcome = req.invoker().invoke(req.ctx(), req.call().clone()).await;
        drop(permit);
        self.record_breaker(&outcome, now_ms);
        if self.allows("egress") {
            early!("egress", self, req, executed_hooks);
            self.stages.push(PipelineStage::Egress);
        }
        if let Some(early) = self.run_remaining(req.ctx(), &mut executed_hooks)? {
            return Ok(early);
        }
        let output = self.translate(outcome)?;
        self.complete_idempotency(&idem_key, &fingerprint, &output, now_ms);
        self.check_parity()?;
        Ok(output)
    }

    fn ensure_valid_chain(&self) -> Result<(), DomainError> {
        if self.chain_valid {
            Ok(())
        } else {
            Err(DomainError::new(
                ErrorKind::Unavailable,
                "PIPELINE_INVALID_CHAIN",
                "invalid declarative chain",
            ))
        }
    }

    fn check_parity(&self) -> Result<(), DomainError> {
        if self.chain.is_none()
            && self.stages().contains(&PipelineStage::Handler)
            && !has_parity_stages(self.stages())
        {
            return Err(DomainError::new(
                ErrorKind::Internal,
                "PIPELINE_PARITY_VIOLATION",
                "pipeline parity violation",
            ));
        }
        Ok(())
    }
    #[expect(clippy::unused_self, reason = "kept as instance stage for composition")]
    fn canonicalize(&self, path: &str) -> Result<String, DomainError> {
        if path.contains("..") || path.contains('\\') || path.contains('\0') || path.contains("%25") {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "PIPELINE_PATH_NOT_CANONICAL",
                "non-canonical request path",
            ));
        }
        Ok(path.to_owned())
    }
    fn apply_pre_policies(&mut self, req: &PipelineRequest<'_>, now_ms: u64) -> Result<(), DomainError> {
        if let Some(ref mut limiter) = self.pre_rate {
            let key = req.client_ip().unwrap_or("global");
            limiter.check_and_consume(key, now_ms)?;
        }
        if let Some(max) = self.max_body_bytes
            && let Some(len) = req.headers().get("content-length")
            && let Ok(parsed) = len.parse::<u64>()
            && parsed > max
        {
            return Err(denied(ErrorKind::InvalidInput));
        }
        let mutating = matches!(req.method(), "POST" | "PUT" | "PATCH" | "DELETE");
        if mutating && req.headers().contains_key("cookie") && !req.headers().contains_key("x-csrf-token") {
            return Err(denied(ErrorKind::Forbidden));
        }
        Ok(())
    }
    fn authenticate(&self, req: &PipelineRequest<'_>) -> Result<Option<String>, DomainError> {
        match self.auth.as_ref() {
            Some(hook) => hook.authenticate(req.headers()),
            None => Ok(None),
        }
    }
    fn authorize_and_quota(
        &mut self,
        req: &PipelineRequest<'_>,
        subject: Option<&str>,
        now_ms: u64,
    ) -> Result<(), DomainError> {
        if let Some(ref guard) = self.guard {
            guard.authorize(subject, &req.call().operation)?;
        }
        if let Some(ref mut limiter) = self.post_rate {
            let key = subject.or_else(|| req.client_ip()).unwrap_or("global");
            limiter.check_and_consume(key, now_ms)?;
        }
        Ok(())
    }
    #[expect(clippy::unused_self, reason = "kept as instance stage for composition")]
    fn fingerprint(&self, req: &PipelineRequest<'_>) -> [u8; 32] {
        sha256(&req.call().payload)
    }
    #[expect(clippy::unused_self, reason = "kept as instance stage for composition")]
    fn idem_key(
        &self,
        req: &PipelineRequest<'_>,
        subject: Option<&str>,
        canonical: &str,
    ) -> String {
        let query = req.path().split_once('?').map_or("", |(_, query)| query);
        let supplied_key = req
            .headers()
            .get("idempotency-key")
            .map_or("public", String::as_str);
        format!(
            "{:?}:{}:{}:{}:{}:{}",
            req.ctx().tenant(),
            subject.unwrap_or("public"),
            req.method(),
            canonical,
            query,
            supplied_key
        )
    }
    fn claim_idempotency(
        &mut self,
        key: &str,
        fingerprint: &[u8; 32],
        now_ms: u64,
    ) -> Result<Option<Vec<u8>>, DomainError> {
        match self.idempotency.as_mut() {
            Some(guard) => guard.acquire(key, *fingerprint, now_ms).map_err(DomainError::from),
            None => Ok(None),
        }
    }
    fn acquire_concurrency(&self) -> Result<Option<BulkheadPermit>, DomainError> {
        match self.bulkhead.as_ref() {
            Some(bulkhead) => bulkhead.try_acquire().map(Some).map_err(DomainError::from),
            None => Ok(None),
        }
    }
    fn check_breaker(&mut self, now_ms: u64) -> Result<(), DomainError> {
        match self.breaker.as_mut() {
            Some(breaker) => breaker.allow(now_ms, None).map_err(DomainError::from),
            None => Ok(()),
        }
    }
    fn record_breaker(&mut self, outcome: &Result<OperationOutput, DomainError>, now_ms: u64) {
        if let Some(ref mut breaker) = self.breaker {
            let call_outcome = match outcome {
                Ok(_) => CallOutcome::Success,
                Err(err) if err.kind().http_status() < 500 => CallOutcome::ClientError,
                Err(_) => CallOutcome::ServerFailure,
            };
            breaker.record_outcome(call_outcome, now_ms, None);
        }
    }
    #[expect(clippy::unused_self, reason = "kept as instance stage for composition")]
    fn translate(&self, outcome: Result<OperationOutput, DomainError>) -> Result<OperationOutput, DomainError> {
        outcome.map_err(|err| {
            let message = if err.kind() == ErrorKind::Internal {
                String::from("internal operation failure")
            } else {
                HeaderSanitize::sanitize_component(err.message())
            };
            DomainError::with_owned_message(err.kind(), err.code(), message)
        })
    }
    fn complete_idempotency(
        &mut self,
        key: &str,
        fingerprint: &[u8; 32],
        output: &OperationOutput,
        now_ms: u64,
    ) {
        if let Some(ref mut guard) = self.idempotency {
            guard.complete(key, *fingerprint, output.payload.clone(), now_ms);
        }
    }
}
fn now_millis() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(u64::MAX)
}
fn cancelled() -> DomainError {
    DomainError::new(
        ErrorKind::Cancelled,
        "PIPELINE_CANCELLED",
        "operation cancelled before dispatch",
    )
}
fn denied(kind: ErrorKind) -> DomainError {
    DomainError::new(kind, "PIPELINE_DENIED", "request denied by policy")
}
