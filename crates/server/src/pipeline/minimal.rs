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

    /// True only when every configured-behavior surface is at its default
    /// and CSRF verification would be a no-op for this request.
    ///
    /// Invariants for the fields not consulted here: `lifecycle_hooks`,
    /// `access_refused_flag` and `subject_slot` are only written by guard
    /// denial emission and subject propagation, both unreachable while
    /// `guard`/`named_guards`/`auth` stay unset (checked below);
    /// `keepalive` is never read on the invoke path.
    fn minimal_eligible(&self, req: &PipelineRequest<'_>) -> bool {
        let csrf_bites = (req.headers().contains_key("cookie") || req.headers().contains_key("origin"))
            && !matches!(req.method(), "GET" | "HEAD" | "OPTIONS");
        #[cfg(feature = "resilience")]
        let error_chain_clear = self.error_chain.route_status().is_none()
            && self.error_chain.group_status().is_none()
            && self.error_chain.global_status().is_none()
            && self.error_chain.default_status().is_none();
        #[cfg(not(feature = "resilience"))]
        let error_chain_clear = true;
        !csrf_bites
            && self.allowed_hosts.is_none()
            && self.allowed_origins.is_none()
            && self.skip_paths.is_empty()
            && self.skip_rules.is_empty()
            && self.max_response_bytes.is_none()
            && self.uniform_quota.is_none()
            && self.pre_gcra.is_none()
            && self.post_rate.is_none()
            && self.token_bucket.is_none()
            && self.window_limiter.is_none()
            && self.auth.is_none()
            && !self.has_guard_participant()
            && !self.has_named_guard_participants()
            && !self.has_error_recoverer_participants()
            && self.error_renderer.is_none()
            && !self.has_body_checker_participant()
            && self.json_codec.is_none()
            && self.idempotency.is_none()
            && self.breaker.is_none()
            && self.breaker_probe.is_none()
            && self.chain_valid
            && self.route_breakers.is_empty()
            && self.bulkhead.is_none()
            && self.breaker_observer.is_none()
            && self.shedder.is_none()
            && self.bruteforce.is_none()
            && self.retry.is_none()
            && self.timeout_ms.is_none()
            && self.request_scope.is_none()
            && self.rate_key_resolver.is_none()
            && self.rate_key_path_resolver.is_none()
            && self.route_table.is_none()
            && self.features.is_empty()
            && self.feature_checker.is_none()
            && self.chain.is_none()
            && self.hooks.is_empty()
            && self.call_layers.is_empty()
            && !self.has_interceptor_participants()
            && self.csrf_cookie_mode.is_none()
            && self.csrf_signing_key.is_none()
            && !self.dynamic_etag
            && matches!(self.failure_policy, FailurePolicy::FailClosed)
            && error_chain_clear
    }
}

#[cfg(test)]
#[path = "minimal_tests.rs"]
mod tests;
