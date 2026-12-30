//! Minimal dispatch for an unconfigured pipeline.
//!
//! When nothing is configured the seven stages would only run their
//! empty-config branches, so the request goes straight to the invoker
//! after the checks that still bite without configuration: canonical
//! path validation, edge header validation, the pipeline body cap
//! when set, and a lone `pre_rate_limit` consumed at the same point
//! (after edge, before the cap) and released on handler 5xx exactly
//! like the full path. Any other configured piece (GCRA, auth, guard,
//! idempotency, breaker, hooks, route table, CSRF cookie traffic on a
//! mutation, ...) keeps the full stage path.

use orion_contracts::{DomainError, ErrorKind, OperationOutput};
use orion_resilience::{FailurePolicy, RateLimitDimension};
use orion_runtime::PipelineStage;

use crate::pipeline_edge::validate_edge as validate_edge_request;

use super::{Pipeline, PipelineRequest};

impl Pipeline {
    /// Runs the request on the minimal path when eligible, else `None`.
    pub(super) async fn invoke_minimal(
        &mut self,
        req: &mut PipelineRequest<'_>,
        now_ms: u64,
    ) -> Option<Result<OperationOutput, DomainError>> {
        if !self.minimal_eligible(req) {
            return None;
        }
        if let Err(error) = orion_security::canonicalize_path(req.path()) {
            return Some(self.recover_pre_handler(req, None, now_ms, DomainError::from(error)).await);
        }
        self.stages.push(PipelineStage::Ingress);
        if let Err(error) = validate_edge_request(req, None, None) {
            return Some(self.recover_pre_handler(req, None, now_ms, error).await);
        }
        self.stages.extend([PipelineStage::Security, PipelineStage::Auth]);
        // Mirror `apply_pre_policies`: pre-rate is consumed before the cap,
        // so an over-cap request still burns its permit.
        let rate_rejected = if self.pre_rate.is_some() {
            let fallback = match req.client_ip() {
                Some(ip) => RateLimitDimension::Ip.scoped_key(ip),
                None => String::from("global"),
            };
            let key = self.resolved_rate_key(req, fallback);
            match self.pre_rate.as_mut() {
                Some(shared) => {
                    let mut limiter = shared.lock();
                    match limiter.check_and_consume(&key, now_ms) {
                        Ok(remaining) => {
                            self.quota_grants.pre_rate = Some(super::quotas::QuotaGrant {
                                key: key.clone(),
                                window_start: limiter.current_window_start(&key).unwrap_or(0),
                                limit: u64::from(limiter.effective_limit(&key)),
                                remaining: u64::from(remaining),
                                reset_after_ms: limiter.window_resets_in_ms(&key, now_ms),
                            });
                            false
                        }
                        Err(_) => true,
                    }
                }
                None => false,
            }
        } else {
            false
        };
        if rate_rejected {
            return Some(Ok(self.rate_limited_output(req, now_ms)));
        }
        if let Some(cap) = self.max_body_bytes
            && Self::body_exceeds_cap(req, cap)
        {
            let error = DomainError::new(
                ErrorKind::PayloadTooLarge,
                "PAYLOAD_TOO_LARGE",
                "request body exceeds route limit",
            );
            return Some(self.recover_pre_handler(req, None, now_ms, error).await);
        }
        self.stages.extend([
            PipelineStage::AccessGate,
            PipelineStage::Resilience,
            PipelineStage::Handler,
            PipelineStage::Egress,
        ]);
        // Eligibility guarantees no retry and no interceptors, so an owned
        // call can move straight into the invoker; borrowed views clone.
        let call = req.take_call().unwrap_or_else(|| req.call().clone());
        let outcome = match super::panic_guard::catch_future_labeled("handler", self.panic_sink(), || {
            req.invoker().invoke(req.ctx(), call)
        })
        .await
        {
            Ok(outcome) => outcome,
            Err(panic_error) => Err(panic_error),
        };
        // Quota refunds are decided once at `Pipeline::invoke` exit from
        // the recorded grants (this path also flows through it).
        match self.translate(outcome) {
            Ok(output) => Some(self.finish_output(req, None, output)),
            Err(error) => Some(self.finish_chained(None, error)),
        }
    }

    /// Mirrors the declared/actual cap check in `apply_pre_policies` for
    /// the pipeline-level cap (no route table on this path).
    fn body_exceeds_cap(req: &PipelineRequest<'_>, cap: u64) -> bool {
        let declared_over = req
            .headers()
            .get("content-length")
            .and_then(|len| len.parse::<u64>().ok())
            .is_some_and(|parsed| parsed > cap);
        let actual_over = u64::try_from(req.call().payload.len()).unwrap_or(u64::MAX) > cap;
        declared_over || actual_over
    }

    /// Computes the [`super::ActiveStages`] bitmask reflecting every configured optional stage.
    #[must_use]
    pub fn compute_active_stages(&self) -> super::ActiveStages {
        use super::ActiveStages;
        let mut mask = ActiveStages::empty();
        if self.allowed_hosts.is_some()
            || self.allowed_origins.is_some()
            || self.strict_rpc_content_type.is_some()
            || self.cors_origin_predicate.is_some()
        {
            mask.set(ActiveStages::EDGE_POLICY);
        }
        if !self.skip_paths.is_empty() || !self.skip_rules.is_empty() { mask.set(ActiveStages::SKIP_RULES); }
        if self.max_response_bytes.is_some() { mask.set(ActiveStages::RESPONSE_CAP); }
        if self.uniform_quota.is_some() { mask.set(ActiveStages::UNIFORM_QUOTA); }
        if self.pre_gcra.is_some() { mask.set(ActiveStages::PRE_GCRA); }
        if self.post_rate.is_some() || self.token_bucket.is_some() || self.window_limiter.is_some() { mask.set(ActiveStages::POST_QUOTAS); }
        if self.auth.is_some() { mask.set(ActiveStages::AUTH); }
        if self.has_guard_participant() || self.has_named_guard_participants() || self.has_error_recoverer_participants() || self.has_body_checker_participant() || self.has_interceptor_participants() { mask.set(ActiveStages::PARTICIPANTS); }
        if !self.error_renderers.is_empty() { mask.set(ActiveStages::ERROR_RENDERERS); }
        if self.json_codec.is_some() { mask.set(ActiveStages::JSON_CODEC); }
        if self.idempotency.is_some() { mask.set(ActiveStages::IDEMPOTENCY); }
        if self.breaker.is_some() || self.breaker_probe.is_some() || !self.route_breakers.is_empty() || self.bulkhead.is_some() || self.breaker_observer.is_some() || self.shedder.is_some() || self.bruteforce.is_some() || self.retry.is_some() || self.timeout_ms.is_some() { mask.set(ActiveStages::RESILIENCE); }
        if self.request_scope.is_some() || self.durable_scope_strategy.is_some() { mask.set(ActiveStages::SCOPES); }
        if self.rate_key_resolver.is_some() || self.rate_key_path_resolver.is_some() { mask.set(ActiveStages::RATE_KEY_RESOLVER); }
        if self.route_table.is_some() { mask.set(ActiveStages::ROUTE_TABLE); }
        if !self.features.is_empty() || self.feature_checker.is_some() { mask.set(ActiveStages::FEATURES); }
        if self.chain.is_some() || !self.chain_valid { mask.set(ActiveStages::STAGE_CHAIN); }
        if !self.hooks.is_empty() || !self.call_layers.is_empty() { mask.set(ActiveStages::HOOKS_AND_LAYERS); }
        if self.csrf_cookie_mode.is_some() || self.csrf_signing_key.is_some() { mask.set(ActiveStages::CSRF_PROTECTION); }
        if self.dynamic_etag { mask.set(ActiveStages::DYNAMIC_ETAG); }
        if !matches!(self.failure_policy, FailurePolicy::FailClosed) { mask.set(ActiveStages::FAIL_OPEN); }
        #[cfg(feature = "resilience")]
        if self.error_chain.route_status().is_some() || self.error_chain.group_status().is_some() || self.error_chain.global_status().is_some() || self.error_chain.default_status().is_some() { mask.set(ActiveStages::ERROR_CHAIN); }
        if self.stage_tracer.is_some() { mask.set(ActiveStages::STAGE_TRACER); }
        mask
    }

    fn minimal_eligible(&self, req: &PipelineRequest<'_>) -> bool {
        let csrf_bites = (req.headers().contains_key("cookie") || req.headers().contains_key("origin"))
            && !matches!(req.method(), "GET" | "HEAD" | "OPTIONS");
        let stages = self.frozen_stages.unwrap_or_else(|| self.compute_active_stages());
        !csrf_bites && stages.is_minimal_compatible()
    }
}

#[cfg(test)]
#[path = "minimal_tests.rs"]
mod tests;
