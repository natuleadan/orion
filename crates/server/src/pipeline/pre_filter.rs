//! Pre-handler invocation phases and error recovery.

use std::collections::BTreeSet;

use orion_contracts::{DomainError, ErrorKind, OperationOutput};
use orion_runtime::PipelineStage;

use crate::pipeline_edge::validate_edge as validate_edge_request;
use crate::route_policies::RoutePolicy;

use super::identity::{AuthIdentity, AuthPresence, effective_call_context};
use super::panic_guard::IdempotencyLeaseGuard;
use super::stages::denied;
use super::{IdempotencyContext, Pipeline, PipelineRequest};

pub(super) enum PreHandlerOutcome {
    Early(OperationOutput),
    PostAuthErr {
        effective_ctx: orion_contracts::CallContext,
        error: DomainError,
    },
    Proceed {
        subject_owned: Option<String>,
        effective_ctx: orion_contracts::CallContext,
        idem: IdempotencyContext,
        lease_guard: Option<IdempotencyLeaseGuard>,
    },
}

impl Pipeline {
    pub(super) async fn run_pre_handler(
        &mut self,
        req: &PipelineRequest<'_>,
        route: Option<(&str, &RoutePolicy)>,
        skip_stages: &[orion_runtime::SkipStage],
        now_ms: u64,
        executed_hooks: &mut BTreeSet<String>,
    ) -> Result<PreHandlerOutcome, DomainError> {
        let auth_presence = if self.auth.is_some() { AuthPresence::Configured } else { AuthPresence::Absent };
        let gcra_key = if self.pre_gcra.is_some() {
            let fallback = match req.client_ip() {
                Some(ip) => orion_resilience::RateLimitDimension::Ip.scoped_key(ip),
                None => String::from("global"),
            };
            Some(self.resolved_rate_key(req, fallback))
        } else {
            None
        };
        if let (Some(shared), Some(key)) = (self.pre_gcra.as_mut(), gcra_key) {
            let mut guard = shared.lock();
            if let Err(rejection) = guard.try_acquire(&key, now_ms) {
                let burst = u64::from(guard.policy().burst().get());
                return Ok(PreHandlerOutcome::Early(crate::pipeline::quota_headers::rate_limited_output_typed(
                    crate::pipeline::quota_headers::RateLimited {
                        retry_after_ms: rejection.retry_after_ms(),
                        limit: burst,
                        remaining: 0,
                    },
                    self.rate_limit_header_mode,
                )));
            }
        }
        let mut identity: Option<AuthIdentity> = None;
        if self.allows("ingress") {
            if let Some(output) = self.run_stage_hooks("ingress", req.ctx(), executed_hooks)? {
                return Ok(PreHandlerOutcome::Early(output));
            }
            self.stages.push(PipelineStage::Ingress);
            validate_edge_request(req, self.allowed_hosts.as_ref(), self.allowed_origins.as_deref())?;
            if let Some(ref policy) = self.strict_rpc_content_type {
                let ct = req
                    .headers()
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                    .map(|(_, v)| v.as_str());
                policy.verify(req.method(), ct).map_err(DomainError::from)?;
            }
        }
        if self.allows("security") {
            if let Some(output) = self.run_stage_hooks("security", req.ctx(), executed_hooks)? {
                return Ok(PreHandlerOutcome::Early(output));
            }
            self.stages.push(PipelineStage::Security);
        }
        if self.allows("auth") {
            if let Some(output) = self.run_stage_hooks("auth", req.ctx(), executed_hooks)? {
                return Ok(PreHandlerOutcome::Early(output));
            }
            self.stages.push(PipelineStage::Auth);
            identity = match self.authenticate_stage(req, now_ms, route, skip_stages) {
                Ok(resolved) => resolved,
                Err(err) if err.code() == "RES_RATE_LIMITED" && err.kind() == ErrorKind::RateLimited && self.pre_rate.is_some() => {
                    return Ok(PreHandlerOutcome::Early(self.rate_limited_output(req, now_ms)));
                }
                Err(err) => return Err(err),
            };
        }
        let subject_owned = identity.as_ref().map(|id| id.subject.clone());
        let effective_ctx = effective_call_context(req.ctx(), auth_presence, identity.as_ref());
        let eff_req = req.with_ctx(&effective_ctx);
        match self.post_auth_pre_handler(
            &eff_req,
            route,
            skip_stages,
            now_ms,
            subject_owned.as_deref(),
            executed_hooks,
        ).await {
            Ok((idem, lease_guard, None)) => Ok(PreHandlerOutcome::Proceed {
                subject_owned,
                effective_ctx,
                idem,
                lease_guard,
            }),
            Ok((_, _, Some(early))) => Ok(PreHandlerOutcome::Early(early)),
            Err(error) if error.kind() == ErrorKind::RateLimited && error.code() == "RES_RATE_LIMITED" => {
                Ok(PreHandlerOutcome::Early(crate::pipeline::quota_headers::rate_limited_output_typed(
                    crate::pipeline::quota_headers::RateLimited { retry_after_ms: 1_000, limit: 0, remaining: 0 },
                    self.rate_limit_header_mode,
                )))
            }
            Err(error) => Ok(PreHandlerOutcome::PostAuthErr {
                effective_ctx,
                error,
            }),
        }
    }

    async fn post_auth_pre_handler(
        &mut self,
        eff_req: &PipelineRequest<'_>,
        route: Option<(&str, &RoutePolicy)>,
        skip_stages: &[orion_runtime::SkipStage],
        now_ms: u64,
        subject: Option<&str>,
        executed_hooks: &mut BTreeSet<String>,
    ) -> Result<(IdempotencyContext, Option<IdempotencyLeaseGuard>, Option<OperationOutput>), DomainError> {
        let dummy_idem = || IdempotencyContext { fingerprint: [0_u8; 32], key: String::new() };
        if self.allows("guard") {
            if let Some(output) = self.run_stage_hooks("guard", eff_req.ctx(), executed_hooks)? {
                return Ok((dummy_idem(), None, Some(output)));
            }
            self.stages.push(PipelineStage::AccessGate);
            {
                match self.authorize_and_quota(eff_req, subject, now_ms, route, skip_stages) {
                    Ok(()) => {}
                    Err(super::stages::QuotaAuthError::Quota(rejection)) => {
                        return Ok((dummy_idem(), None, Some(crate::pipeline::quota_headers::rate_limited_output_typed(rejection, self.rate_limit_header_mode))));
                    }
                    Err(super::stages::QuotaAuthError::Domain(error)) => return Err(error),
                }
                // Token and sliding rejections arrive as typed quota errors above.
            }
        }
        self.validate_route_body(eff_req, route)?;
        Self::validate_route_query_form(eff_req, route)?;
        let idem = if self.idempotency.is_some() {
            match crate::idempotency::idempotency_participation(
                eff_req.method(),
                eff_req.headers().get("idempotency-key").map(String::as_str),
                self.idempotency_key_max_bytes,
            ) {
                crate::idempotency::IdempotencyParticipation::Invalid => {
                    return Err(DomainError::new(
                        ErrorKind::InvalidInput,
                        "IDEMPOTENCY_KEY_INVALID",
                        "idempotency key must be non-empty and within the configured length",
                    ));
                }
                crate::idempotency::IdempotencyParticipation::Present(_) => IdempotencyContext {
                    fingerprint: self.fingerprint(eff_req),
                    key: self.idem_key(eff_req, subject),
                },
                crate::idempotency::IdempotencyParticipation::Skip
                | crate::idempotency::IdempotencyParticipation::Absent => {
                    IdempotencyContext { fingerprint: [0; 32], key: String::new() }
                }
            }
        } else {
            IdempotencyContext { fingerprint: [0; 32], key: String::new() }
        };
        let (replayed, lease_guard) = self.resilience_stage(eff_req, &idem, now_ms, executed_hooks).await?;
        if let Some(replayed) = replayed {
            self.release_uniform_ingress(eff_req.call().payload.len());
            let early = self.finish_early(eff_req, route, replayed, now_ms)?;
            return Ok((dummy_idem(), None, Some(early)));
        }
        if !self.allows("handler") {
            return Err(denied(ErrorKind::Unavailable));
        }
        if let Some(output) = self.run_stage_hooks("handler", eff_req.ctx(), executed_hooks)? {
            return Ok((dummy_idem(), None, Some(output)));
        }
        Ok((idem, lease_guard, None))
    }

    pub(super) async fn recover_pre_handler(
        &mut self,
        req: &PipelineRequest<'_>,
        route: Option<(&str, &RoutePolicy)>,
        now_ms: u64,
        error: DomainError,
    ) -> Result<OperationOutput, DomainError> {
        let has_route_recoverer = route.is_some_and(|(_, policy)| policy.error_recoverer.is_some());
        if !self.has_error_recoverer_participants() && !has_route_recoverer && self.call_layers.is_empty() {
            return Err(error);
        }
        let mut outcome = self.translate(Err(error));
        self.apply_error_recoverers(req, route.map(|(_, policy)| policy), &mut outcome).await;
        self.run_layers_after(req.ctx(), &mut outcome).await;
        match outcome {
            Ok(output) => self.finish_early(req, route, output, now_ms),
            Err(filtered) => Err(filtered),
        }
    }
}
