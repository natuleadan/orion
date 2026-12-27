//! Per-stage implementations for the canonical seven-stage pipeline.
//!
//! Holds the stage helpers behind `Pipeline::invoke`.

use std::collections::BTreeSet;
use std::time::{SystemTime, UNIX_EPOCH};
use std::vec::Vec;

use orion_contracts::{DomainError, ErrorKind, OperationOutput, TenantScope};
use orion_crypto::sha256;
use orion_resilience::{BulkheadPermit, FailurePolicy, RateLimitDimension, decide};
use orion_runtime::PipelineStage;
use orion_security::{HeaderSanitize, canonicalize_path};

use crate::route_policies::RoutePolicy;
use crate::transport_profile::has_parity_stages;
use super::{AuthIdentity, IdempotencyContext, Pipeline, PipelineRequest, ResolvedRequest};

/// Typed failure of the authorize-and-quota stage (domain error or quota rejection).
#[derive(Debug)]
pub(super) enum QuotaAuthError {
    /// Domain failure from guards.
    Domain(DomainError),
    /// Typed quota rejection rendered by the caller as a `429` output.
    Quota(crate::pipeline::quota_headers::RateLimited),
}


impl Pipeline {

    /// Resolves the canonical path, skipped stages, route policy and preflight.
    ///
    /// Runs once at ingress: a single shared canonicalization whose output
    /// every later stage reuses, so guards never diverge across path forms.
    pub(super)fn resolve_request(&self, req: &PipelineRequest<'_>) -> Result<ResolvedRequest, DomainError> {
        let canonical = canonicalize_path(req.path())?;
        let skip = self.skip_stages_for(&canonical);
        let route: Option<(String, RoutePolicy)> = self
            .route_table
            .as_ref()
            .and_then(|table| table.policy_for(&canonical))
            .map(|(pattern, policy)| (String::from(pattern), policy.clone()));
        if let Some((_, policy)) = route.as_ref() && let Some(gate) = policy.flag_gate.as_deref() {
                let enabled = match &self.feature_checker {
                    Some(checker) => {
                        checker(gate) && (self.features.is_empty() || self.features.contains(gate))
                    }
                    None => self.features.contains(gate),
                };
                if !enabled {
                    return Err(denied(ErrorKind::NotFound));
                }
        }
        if req.method() == "OPTIONS" {
            let rv = route
                .as_ref()
                .map(|(pattern, policy)| (pattern.as_ref(), policy));
            if let Some(preflight) = Self::handle_preflight(req, rv)? {
                return Ok((canonical, skip, route, Some(preflight)));
            }
        }
        Ok((canonical, skip, route, None))
    }
    /// Runs the resilience stage, returning a cached response on idempotent replay
    /// or an RAII lease guard when an in-flight claim is acquired.
    pub(super) async fn resilience_stage(
        &mut self,
        req: &PipelineRequest<'_>,
        idem: &IdempotencyContext,
        now_ms: u64,
        executed_hooks: &mut BTreeSet<String>,
    ) -> Result<(Option<OperationOutput>, Option<super::panic_guard::IdempotencyLeaseGuard>), DomainError> {
        if !self.allows("resilience") {
            return Ok((None, None));
        }
        if let Some(output) = self.run_stage_hooks("resilience", req.ctx(), executed_hooks)? {
            return Ok((Some(output), None));
        }
        self.stages.push(PipelineStage::Resilience);
        let claimable = !idem.key.is_empty();
        if claimable && let Some(replay) = self.claim_idempotency(&idem.key, &idem.fingerprint, now_ms, req.ctx().cancellation()).await? {
            if self.allows("egress") {
                if let Some(output) =
                    self.run_stage_hooks("egress", req.ctx(), executed_hooks)?
                {
                    return Ok((Some(output), None));
                }
                self.stages.push(PipelineStage::Egress);
            }
            if let Some(early) = self.run_remaining(req.ctx(), executed_hooks)? {
                return Ok((Some(early), None));
            }
            return Ok((
                Some(OperationOutput {
                    status: replay.status,
                    payload: replay.payload,
                    metadata: replay.metadata,
                }),
                None,
            ));
        }
        let lease_guard = match (claimable, self.idempotency.as_ref()) {
            (true, Some(crate::shared::Shared::Shared(arc))) => {
                Some(super::panic_guard::IdempotencyLeaseGuard::new(
                    std::sync::Arc::clone(arc),
                    idem.key.clone(),
                ))
            }
            _ => None,
        };
        Ok((None, lease_guard))
    }
    pub(super)fn ensure_valid_chain(&self) -> Result<(), DomainError> {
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

    pub(super)fn check_parity(&self) -> Result<(), DomainError> {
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
    pub(super)fn apply_pre_policies(
        &mut self,
        req: &PipelineRequest<'_>,
        now_ms: u64,
        route: Option<(&str, &RoutePolicy)>,
    ) -> Result<(), DomainError> {
        if self.pre_rate.is_some() {
            let fallback = match req.client_ip() {
                Some(ip) => RateLimitDimension::Ip.scoped_key(ip),
                None => String::from("global"),
            };
            let pre_key = self.resolved_rate_key(req, fallback);
            if let Some(shared) = self.pre_rate.as_mut() {
                let grant = {
                    let mut limiter = shared.lock();
                    let remaining = limiter.check_and_consume(&pre_key, now_ms)?;
                    (
                        limiter.current_window_start(&pre_key).unwrap_or(0),
                        u64::from(limiter.effective_limit(&pre_key)),
                        limiter.window_resets_in_ms(&pre_key, now_ms),
                        remaining,
                    )
                };
                self.quota_grants.pre_rate = Some(super::quotas::QuotaGrant {
                    key: pre_key,
                    window_start: grant.0,
                    limit: grant.1,
                    reset_after_ms: grant.2,
                    remaining: u64::from(grant.3),
                });
            }
        }
        let cap = route
            .as_ref()
            .and_then(|(_, policy)| policy.max_bytes)
            .or(self.max_body_bytes);
        if let Some(max) = cap {
            let declared_over = req
                .headers()
                .get("content-length")
                .and_then(|len| len.parse::<u64>().ok())
                .is_some_and(|parsed| parsed > max);
            let actual_over = u64::try_from(req.call().payload.len()).unwrap_or(u64::MAX) > max;
            if declared_over || actual_over {
                return Err(DomainError::new(
                    ErrorKind::PayloadTooLarge,
                    "PAYLOAD_TOO_LARGE",
                    "request body exceeds route limit",
                ));
            }
        }
        Ok(())
    }
    /// Enforces route `auth_modes`: at least one listed credential kind must be present.
    pub(super)fn check_auth_modes(req: &PipelineRequest<'_>, route: Option<(&str, &RoutePolicy)>) -> Result<(), DomainError> {
        let Some((_, policy)) = route else {
            return Ok(());
        };
        if policy.auth_modes.is_empty() {
            return Ok(());
        }
        let headers = req.headers();
        let scheme_is = |expected: &str| headers.get("authorization").is_some_and(|value| value.split_once(' ').is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case(expected)));
        for mode in &policy.auth_modes {
            let present = match mode.as_str() {
                "bearer" => scheme_is("bearer"),
                "basic" => scheme_is("basic"),
                "api_key" => headers.contains_key("x-api-key"),
                "cookie" => headers.contains_key("cookie"),
                "internal" => headers.contains_key("x-internal-token"),
                _ => continue,
            };
            if present {
                return Ok(());
            }
        }
        Err(denied(ErrorKind::Unauthorized))
    }
    pub(super)fn authenticate(&self, req: &PipelineRequest<'_>) -> Result<Option<AuthIdentity>, DomainError> {
        match self.auth.as_ref() {
            Some(hook) => super::panic_guard::catch_sync("auth-hook", self.panic_sink(), || {
                hook.authenticate_identity(req.headers())
            })
            .and_then(|result| result),
            None => Ok(None),
        }
    }
    /// Runs auth pre-policies, the brute-force gate, authentication and auth modes.
    pub(super)fn authenticate_stage(&mut self, req: &PipelineRequest<'_>, now_ms: u64, route: Option<(&str, &RoutePolicy)>, skip: &[orion_runtime::SkipStage]) -> Result<Option<AuthIdentity>, DomainError> {
        let skip_authn = skip.contains(&orion_runtime::SkipStage::Authn);
        let skip_csrf = skip.contains(&orion_runtime::SkipStage::Csrf);
        let skip_quota = skip.contains(&orion_runtime::SkipStage::Quota);
        let skip_mfa = skip.contains(&orion_runtime::SkipStage::Mfa);
        if !skip_quota {
            self.apply_pre_policies(req, now_ms, route)?;
        }
        let mut identity = None;
        if !skip_authn {
            if let Some(shared) = self.bruteforce.as_mut() {
                let protector = shared.lock();
                let actor = req.client_ip().unwrap_or("anon");
                protector
                    .check(&req.call().operation, actor, now_ms)
                    .map_err(DomainError::from)?;
            }
            #[cfg(feature = "auth")]
            let auth_outcome = match route.and_then(|(_, policy)| policy.jwt_issuer.as_ref()) {
                Some(issuer) => super::identity::authenticate_with_issuer(issuer, req, now_ms),
                None => self.authenticate(req),
            };
            #[cfg(not(feature = "auth"))]
            let auth_outcome = self.authenticate(req);
            if let Some(shared) = self.bruteforce.as_mut() {
                let mut protector = shared.lock();
                let actor = req.client_ip().unwrap_or("anon");
                match &auth_outcome {
                    Ok(Some(_)) => protector.record_success(&req.call().operation, actor),
                    Err(_) => protector.record_failure(&req.call().operation, actor, now_ms),
                    Ok(None) => {}
                }
            }
            identity = match auth_outcome {
                Ok(resolved) => resolved,
                Err(error) => {
                    #[cfg(all(feature = "resilience", feature = "auth"))]
                    if crate::pipeline_auth::presented_malformed(req.headers(), self.auth_challenge_mode) {
                        return Err(DomainError::new(
                            ErrorKind::BadRequest,
                            "AUTH_INVALID_REQUEST",
                            "malformed credential",
                        ));
                    }
                    return Err(error);
                }
            };
            self.identity_transport = identity.as_ref().map_or(super::identity::CredentialTransport::Header, |resolved| resolved.transport);
            #[cfg(all(feature = "resilience", feature = "auth"))]
            if identity.is_none()
                && crate::pipeline_auth::presented_malformed(req.headers(), self.auth_challenge_mode)
            {
                return Err(DomainError::new(
                    ErrorKind::BadRequest,
                    "AUTH_INVALID_REQUEST",
                    "malformed credential",
                ));
            }
        }
        if !skip_csrf {
            self.apply_csrf_stage(req, route, identity.as_ref())?;
        }
        if !skip_mfa
            && let Some(max_age_secs) = route.and_then(|(_, policy)| policy.mfa_step_up_max_age_secs)
        {
            let authenticated = identity
                .as_ref()
                .map(|id| id.subject.as_str())
                .ok_or_else(|| denied(ErrorKind::Forbidden))?;
            let hook = self
                .auth
                .as_ref()
                .ok_or_else(|| denied(ErrorKind::Forbidden))?;
            super::panic_guard::catch_sync("mfa-hook", self.panic_sink(), || {
                hook.require_mfa_step_up(req.headers(), authenticated, now_ms / 1_000, max_age_secs)
            })??;
        }
        if !skip_authn {
            Self::check_auth_modes(req, route)?;
        }
        Ok(identity)
    }
    pub(super)fn authorize_and_quota(&mut self, req: &PipelineRequest<'_>, subject: Option<&str>, now_ms: u64, route: Option<(&str, &RoutePolicy)>, skip: &[orion_runtime::SkipStage]) -> Result<(), QuotaAuthError> {
        let skip_guard = skip.contains(&orion_runtime::SkipStage::Guard);
        let skip_quota = skip.contains(&orion_runtime::SkipStage::Quota);
        if !skip_guard
            && let Some(guard) = self.participant_guard()
            && let Err(error) = match super::panic_guard::catch_sync("guard-hook", self.panic_sink(), || {
                guard.authorize_ctx(req.ctx(), subject, &req.call().operation)
            }) {
                Ok(result) => result,
                Err(panic_error) => Err(panic_error),
            }
        {
            if error.kind() == ErrorKind::Forbidden {
                self.emit_access_refused("<global>");
            }
            return Err(QuotaAuthError::Domain(DomainError::with_owned_message(error.kind(), error.code(), String::from("guard refused this route"))));
        }
        if !skip_guard {
            self.check_named_guards(req.ctx(), route, subject, &req.call().operation).map_err(QuotaAuthError::Domain)?;
        }
        if skip_quota {
            return Ok(());
        }
        // Anonymous routes have no authenticated subject and omit post-auth quotas.
        let resolved_post = match post_auth_key(subject) {
            Some(fallback) => Some(self.resolved_rate_key(req, fallback)),
            None => self.custom_rate_key(req),
        };
        if let Some(shared) = self.post_rate.as_mut() && let Some(key) = &resolved_post {
            let mut guard = shared.lock();
            let post_outcome = guard.check_post_auth(key, now_ms);
            if post_outcome.is_ok() {
                self.quota_grants.post_rate = Some(super::quotas::QuotaGrant {
                    key: key.clone(),
                    window_start: guard.current_window_start(key).unwrap_or(0),
                    limit: u64::from(guard.effective_limit(key)),
                    remaining: u64::from(post_outcome.as_ref().ok().copied().unwrap_or(0)),
                    reset_after_ms: guard.window_resets_in_ms(key, now_ms),
                });
            }
            if post_outcome.is_err() {
                return Err(QuotaAuthError::Quota(crate::pipeline::quota_headers::RateLimited {
                    retry_after_ms: guard.window_resets_in_ms(key, now_ms),
                    limit: u64::from(guard.effective_limit(key)),
                    remaining: u64::from(guard.remaining_post_auth(key, now_ms)),
                }));
            }
        }
        self.check_token_bucket(req, subject, now_ms).map_err(QuotaAuthError::Quota)?;
        self.check_sliding_window(req, subject, now_ms).map_err(QuotaAuthError::Quota)?;
        Ok(())
    }
    #[expect(clippy::unused_self, reason = "kept as instance stage for composition")]
    pub(super)fn fingerprint(&self, req: &PipelineRequest<'_>) -> [u8; 32] {
        sha256(&req.call().payload)
    }
    #[expect(clippy::unused_self, reason = "kept as instance stage for composition")]
    pub(super)fn idem_key(&self, req: &PipelineRequest<'_>, subject: Option<&str>) -> String {
        // Length-prefixed canonical form (unambiguous separators, query pairs
        // sorted): the fingerprint travels separately so key reuse with a
        // different body still surfaces as `IdempotencyConflict`.
        let (raw_head, raw_query) =
            req.path().split_once('?').map_or((req.path(), ""), |(h, q)| (h, q));
        let mut pairs: Vec<&str> = raw_query.split('&').filter(|p| !p.is_empty()).collect();
        pairs.sort_unstable();
        let base = canonicalize_path(raw_head).unwrap_or_else(|_| String::from(raw_head));
        let path = if pairs.is_empty() {
            base
        } else {
            format!("{base}?{}", pairs.join("&"))
        };
        let tenant = match req.ctx().tenant() {
            TenantScope::Tenant(id) => id.to_string(),
            other => String::from(if matches!(other, TenantScope::Global) { "global" } else { "unknown" }),
        };
        let subject = subject.unwrap_or("public");
        let supplied = req.headers().get("idempotency-key").map_or("public", String::as_str);
        format!("{}:{}|{}:{}|{}:{}|{}:{}|{}:{}", req.method().len(), req.method(), path.len(), path, tenant.len(), tenant, subject.len(), subject, supplied.len(), supplied)
    }
    pub(super)fn acquire_concurrency(&mut self) -> Result<Option<BulkheadPermit>, DomainError> {
        if let Some(ref shedder) = self.shedder {
            let in_flight = self.bulkhead.as_mut().map_or(0, |shared| shared.lock().active());
            shedder.admit(in_flight).map_err(DomainError::from)?;
        }
        match self.bulkhead.as_mut() {
            Some(shared) => shared.lock().try_acquire().map(Some).map_err(DomainError::from),
            None => Ok(None),
        }
    }
    /// Admits through exactly one breaker: the route breaker when the template
    /// has one, otherwise the global breaker (never both, so a half-open probe
    /// is never leaked and the recorded outcome reaches the same breaker).
    ///
    /// On refusal, returns the terminal `503` output with `Retry-After` taken
    /// from that same breaker; other admission failures stay errors.
    pub(super)fn check_selected_breaker(&mut self, route_template: Option<&str>, now_ms: u64, failure_policy: FailurePolicy) -> Result<Option<OperationOutput>, DomainError> {
        let has_route = route_template.is_some_and(|template| self.route_breakers.contains_key(template));
        let key = if has_route { route_template } else { None };
        let retry_after_ms = self.selected_breaker_retry_after_ms(key, now_ms);
        let probe_was_in_flight = self.selected_probe_in_flight(key);
        match self.check_breaker_for(key, now_ms, failure_policy) {
            Ok(()) => { if !probe_was_in_flight { self.arm_probe_guard(key); } Ok(None) }
            Err(error) if error.code() == "RES_CIRCUIT_OPEN" => Ok(Some(crate::pipeline::quota_headers::circuit_open_output(&error, retry_after_ms))),
            Err(error) => Err(error),
        }
    }
    fn selected_probe_in_flight(&mut self, route_template: Option<&str>) -> bool {
        let selected = route_template.and_then(|template| self.route_breakers.get_mut(template));
        let shared = selected.or(self.breaker.as_mut());
        shared.is_some_and(|breaker| breaker.lock().probe_in_flight())
    }
    fn arm_probe_guard(&mut self, route_template: Option<&str>) {
        let slot = {
            let selected = route_template.and_then(|template| self.route_breakers.get_mut(template));
            match selected.or(self.breaker.as_mut()) {
                Some(crate::shared::Shared::Shared(slot)) if slot.lock().is_ok_and(|breaker| breaker.probe_in_flight()) => Some(std::sync::Arc::clone(slot)),
                _ => None,
            }
        };
        if let Some(slot) = slot { self.breaker_probe = Some(crate::pipeline::quota_headers::BreakerProbeGuard::armed(slot)); }
    }
    fn selected_breaker_retry_after_ms(&mut self, route_template: Option<&str>, now_ms: u64) -> u64 {
        let selected = route_template.and_then(|template| self.route_breakers.get_mut(template));
        let shared = selected.or(self.breaker.as_mut());
        shared.map_or(0, |breaker| { let breaker = breaker.lock(); breaker.opened_at_ms().saturating_add(breaker.cooldown_ms()).saturating_sub(now_ms) })
    }
    pub(super)fn check_breaker_for(&mut self, route_template: Option<&str>, now_ms: u64, failure_policy: FailurePolicy) -> Result<(), DomainError> {
        let selected = route_template.and_then(|template| self.route_breakers.get_mut(template));
        let shared = selected.or(self.breaker.as_mut());
        match shared {
            Some(shared) => {
                let mut breaker = shared.lock();
                match breaker.allow(now_ms, self.breaker_observer.as_deref()) {
                    Ok(()) => Ok(()),
                    Err(error) => {
                        // FailOpen proceeds despite the open circuit; FailClosed fast-fails.
                        if decide(breaker.state(), failure_policy).is_ok() { Ok(()) } else { Err(DomainError::from(error)) }
                    }
                }
            }
            None => Ok(()),
        }
    }
    #[expect(clippy::unused_self, reason = "kept as instance stage for composition")]
    pub(super)fn translate(&self, outcome: Result<OperationOutput, DomainError>) -> Result<OperationOutput, DomainError> { outcome.map_err(|err| {
            let status = err.kind().http_status();
            let message = if status >= 500 { String::from("internal operation failure") } else { HeaderSanitize::sanitize_component(err.message()) };
            let translated = DomainError::with_owned_message(err.kind(), err.code(), message);
            match err.backtrace() { Some(trace) => translated.with_backtrace_text(trace.to_owned()), None => translated }
        })
    }
}
pub(super) fn now_millis() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(u64::MAX)
}
pub(super) fn cancelled() -> DomainError {
    DomainError::new(
        ErrorKind::Cancelled,
        "PIPELINE_CANCELLED",
        "operation cancelled before dispatch",
    )
}
pub(super) fn denied(kind: ErrorKind) -> DomainError {
    DomainError::new(kind, "PIPELINE_DENIED", "request denied by policy")
}
/// Builds the post-auth bucket key, or `None` for anonymous routes.
pub(super) fn post_auth_key(subject: Option<&str>) -> Option<String> {
    subject.map(|sub| RateLimitDimension::Identity.scoped_key(sub))
}

#[cfg(test)]
mod tests {
    use super::post_auth_key;

    #[test]
    fn anonymous_routes_omit_post_auth_key() {
        assert!(post_auth_key(None).is_none());
        assert_eq!(post_auth_key(Some("alice")).as_deref(), Some("identity:alice"));
    }
}
