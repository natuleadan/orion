//! Per-stage implementations for the canonical seven-stage pipeline.
//!
//! Holds the stage helpers behind `Pipeline::invoke` so the pipeline root
//! stays within the repository module size; behavior is unchanged.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};
use std::vec::Vec;

use orion_contracts::{DomainError, ErrorKind, OperationOutput, TenantScope};
use orion_crypto::sha256;
use orion_resilience::{BulkheadPermit, CallOutcome, FailurePolicy, IdempotentReplay, RateLimitDimension, decide};
use orion_runtime::PipelineStage;
use orion_security::{
    AuthTransport, CsrfBody, CsrfRoute, HeaderSanitize, canonicalize_path, verify_csrf_request,
};

use crate::route_policies::{CsrfEnforcement, RoutePolicy};
use crate::transport_profile::has_parity_stages;
use super::{AuthIdentity, IdempotencyContext, Pipeline, PipelineRequest, ResolvedRequest};

impl Pipeline {    /// Skips one consumed quota permit per limiter after a server failure.
    pub(super)fn release_quotas(&mut self, req: &PipelineRequest<'_>, subject: Option<&str>) {
        let pre_key = {
            let fallback = match req.client_ip() {
                Some(ip) => RateLimitDimension::Ip.scoped_key(ip),
                None => String::from("global"),
            };
            self.resolved_rate_key(req, fallback)
        };
        if let Some(shared) = self.pre_rate.as_mut() {
            shared.lock().release(&pre_key);
        }
        let post_key = {
            let fallback = match subject {
                Some(sub) => RateLimitDimension::Identity.scoped_key(sub),
                None => match req.client_ip() {
                    Some(ip) => RateLimitDimension::Ip.scoped_key(ip),
                    None => String::from("global"),
                },
            };
            self.resolved_rate_key(req, fallback)
        };
        if let Some(shared) = self.post_rate.as_mut() {
            shared.lock().release(&post_key);
        }
    }

    /// Resolves the canonical path, skip flag, route policy and preflight.
    ///
    /// Runs once at ingress: a single shared canonicalization whose output
    /// every later stage reuses, so guards never diverge across path forms.
    pub(super)fn resolve_request(
        &self,
        req: &PipelineRequest<'_>,
    ) -> Result<ResolvedRequest, DomainError> {
        let canonical = canonicalize_path(req.path())?;
        let skip = self
            .skip_paths
            .iter()
            .any(|prefix| canonical.starts_with(prefix));
        let route: Option<(String, RoutePolicy)> = self
            .route_table
            .as_ref()
            .and_then(|table| table.policy_for(&canonical))
            .map(|(pattern, policy)| (String::from(pattern), policy.clone()));
        if let Some((_, policy)) = route.as_ref() {
            if let Some(gate) = policy.flag_gate.as_deref() {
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
    pub(super)fn resilience_stage(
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
        if let Some(replay) = self.claim_idempotency(&idem.key, &idem.fingerprint, now_ms)? {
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
        let lease_guard = match self.idempotency.as_ref() {
            Some(crate::shared::Shared::Shared(arc)) => {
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
        let pre_key = {
            let fallback = match req.client_ip() {
                Some(ip) => RateLimitDimension::Ip.scoped_key(ip),
                None => String::from("global"),
            };
            self.resolved_rate_key(req, fallback)
        };
        if let Some(shared) = self.pre_rate.as_mut() {
            shared.lock().check_and_consume(&pre_key, now_ms)?;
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
        let csrf = match route {
            Some((_, policy)) => policy.csrf,
            None => CsrfEnforcement::Enforce,
        };
        if !matches!(csrf, CsrfEnforcement::Disabled) {
            let headers = req.headers();
            let transport = if headers.contains_key("cookie") {
                AuthTransport::Cookie
            } else {
                AuthTransport::HeaderToken
            };
            let content_type = headers.get("content-type").map(String::as_str);
            let body_kind = if content_type.is_some_and(|ct| {
                ct.split(';')
                    .next()
                    .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("application/json"))
            }) {
                CsrfBody::Json
            } else {
                CsrfBody::Other
            };
            // Never-exempt pattern: per-route opt-out is `CsrfEnforcement::Disabled`,
            // so no path may self-exempt by matching its own route prefix.
            verify_csrf_request(
                req.method(),
                transport,
                csrf_cookie(headers),
                headers.get("x-csrf-token").map(String::as_str),
                body_kind,
                content_type,
                CsrfRoute::new(req.path(), "\0"),
            )
            .map_err(|_verify| denied(ErrorKind::Forbidden))?;
        }
        Ok(())
    }
    /// Enforces route `auth_modes`: at least one listed credential kind must be present.
    pub(super)fn check_auth_modes(
        req: &PipelineRequest<'_>,
        route: Option<(&str, &RoutePolicy)>,
    ) -> Result<(), DomainError> {
        let Some((_, policy)) = route else {
            return Ok(());
        };
        if policy.auth_modes.is_empty() {
            return Ok(());
        }
        let headers = req.headers();
        let bearer = headers
            .get("authorization")
            .is_some_and(|value| value.starts_with("Bearer "));
        for mode in &policy.auth_modes {
            let present = match mode.as_str() {
                "bearer" => bearer,
                "basic" => headers.get("authorization").is_some_and(|v| v.starts_with("Basic ")),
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
            Some(hook) => hook.authenticate_identity(req.headers()),
            None => Ok(None),
        }
    }
    /// Runs auth pre-policies, the brute-force gate, authentication and auth modes.
    pub(super)fn authenticate_stage(
        &mut self,
        req: &PipelineRequest<'_>,
        now_ms: u64,
        route: Option<(&str, &RoutePolicy)>,
    ) -> Result<Option<AuthIdentity>, DomainError> {
        self.apply_pre_policies(req, now_ms, route)?;
        if let Some(shared) = self.bruteforce.as_mut() {
            let protector = shared.lock();
            let actor = req.client_ip().unwrap_or("anon");
            protector
                .check(&req.call().operation, actor, now_ms)
                .map_err(DomainError::from)?;
        }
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
        let identity = auth_outcome?;
        if let Some(max_age_secs) = route.and_then(|(_, policy)| policy.mfa_step_up_max_age_secs) {
            let authenticated = identity
                .as_ref()
                .map(|id| id.subject.as_str())
                .ok_or_else(|| denied(ErrorKind::Forbidden))?;
            let hook = self
                .auth
                .as_ref()
                .ok_or_else(|| denied(ErrorKind::Forbidden))?;
            hook.require_mfa_step_up(req.headers(), authenticated, now_ms / 1_000, max_age_secs)?;
        }
        Self::check_auth_modes(req, route)?;
        Ok(identity)
    }
    pub(super)fn authorize_and_quota(
        &mut self,
        req: &PipelineRequest<'_>,
        subject: Option<&str>,
        now_ms: u64,
        route: Option<(&str, &RoutePolicy)>,
    ) -> Result<(), DomainError> {
        if let Some(ref guard) = self.guard
            && let Err(error) = guard.authorize_ctx(req.ctx(), subject, &req.call().operation)
        {
            if error.kind() == ErrorKind::Forbidden {
                self.emit_guard_denied("<global>");
            }
            return Err(DomainError::with_owned_message(error.kind(), error.code(), String::from("route guard denied access")));
        }
        self.check_named_guards(req.ctx(), route, subject, &req.call().operation)?;
        // Anonymous routes have no authenticated subject and omit post-auth quotas.
        let resolved_post = match post_auth_key(subject) {
            Some(fallback) => Some(self.resolved_rate_key(req, fallback)),
            None => self.custom_rate_key(req),
        };
        if let Some(shared) = self.post_rate.as_mut() {
            if let Some(key) = resolved_post {
                shared.lock().check_post_auth(&key, now_ms)?;
            }
        }
        self.check_token_bucket(req, subject, now_ms)?;
        self.check_sliding_window(req, subject, now_ms)?;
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
    pub(super)fn claim_idempotency(&mut self, key: &str, fingerprint: &[u8; 32], now_ms: u64) -> Result<Option<IdempotentReplay>, DomainError> {
        match self.idempotency.as_mut() {
            Some(shared) => shared.lock().acquire_replay(key, *fingerprint, now_ms).map_err(DomainError::from),
            None => Ok(None),
        }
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
    pub(super)fn check_breaker(
        &mut self,
        now_ms: u64,
        failure_policy: FailurePolicy,
    ) -> Result<(), DomainError> {
        match self.breaker.as_mut() {
            Some(shared) => {
                let mut breaker = shared.lock();
                match breaker.allow(now_ms, self.breaker_observer.as_deref()) {
                    Ok(()) => Ok(()),
                    Err(error) => {
                        // FailOpen proceeds to the handler despite the open
                        // circuit; FailClosed fast-fails with the rejection.
                        if decide(breaker.state(), failure_policy).is_ok() {
                            Ok(())
                        } else {
                            Err(DomainError::from(error))
                        }
                    }
                }
            }
            None => Ok(()),
        }
    }
    pub(super)fn record_breaker(&mut self, outcome: &Result<OperationOutput, DomainError>, now_ms: u64) {
        if let Some(shared) = self.breaker.as_mut() {
            let mut breaker = shared.lock();
            let call_outcome = match outcome {
                Ok(_) => CallOutcome::Success,
                Err(err) if err.kind().http_status() < 500 => CallOutcome::ClientError,
                Err(_) => CallOutcome::ServerFailure,
            };
            breaker.record_outcome(call_outcome, now_ms, self.breaker_observer.as_deref());
        }
    }
    #[expect(clippy::unused_self, reason = "kept as instance stage for composition")]
    pub(super)fn translate(&self, outcome: Result<OperationOutput, DomainError>) -> Result<OperationOutput, DomainError> {
        outcome.map_err(|err| {
            let status = err.kind().http_status();
            let message = if status >= 500 { String::from("internal operation failure") } else { HeaderSanitize::sanitize_component(err.message()) };
            let translated = DomainError::with_owned_message(err.kind(), err.code(), message);
            match err.backtrace() { Some(trace) => translated.with_backtrace_text(trace.to_owned()), None => translated }
        })
    }
    pub(super)fn complete_idempotency(&mut self, key: &str, fingerprint: &[u8; 32], output: &OperationOutput, now_ms: u64) {
        if let Some(shared) = self.idempotency.as_mut() {
            shared.lock().complete_replay(
                key,
                *fingerprint,
                IdempotentReplay {
                    status: output.status,
                    payload: output.payload.clone(),
                    metadata: output.metadata.clone(),
                },
                now_ms,
            );
        }
    }
    /// Releases an in-flight lease without storing a response (error path).
    pub(super)fn release_idempotency(&mut self, key: &str) {
        if let Some(shared) = self.idempotency.as_mut() {
            shared.lock().release(key);
        }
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
/// Extracts the `csrf_token` cookie value, if present.
pub(super) fn csrf_cookie(headers: &BTreeMap<String, String>) -> Option<&str> {
    headers.get("cookie").and_then(|jar| {
        jar.split(';').find_map(|pair| {
            let (name, value) = pair.split_once('=')?;
            if name.trim() == "csrf_token" {
                Some(value.trim())
            } else {
                None
            }
        })
    })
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
