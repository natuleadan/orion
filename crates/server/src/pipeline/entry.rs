//! Pipeline entry points: layered invocation, outcome ceiling and error rendering.

use std::collections::BTreeSet;
use std::sync::Arc;

use orion_contracts::{DomainError, ErrorKind, OperationOutput};
use orion_runtime::PipelineStage;

use super::stages::{cancelled, now_millis};
use super::{Pipeline, PipelineRequest, dispatch_budget, pre_filter};

impl Pipeline {
    /// Runs all seven stages and returns the operation output.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when any stage short-circuits or the operation
    /// fails. Server-side messages are reduced to the stable code in stage 7.
    pub async fn invoke(&mut self, req: PipelineRequest<'_>) -> Result<OperationOutput, DomainError> {
        let req = match (&req.app_state(), &self.app_state) { (None, Some(state)) => req.with_app_state(Arc::clone(state)), _ => req };
        let resolved_durable = match &self.durable_scope_strategy {
            Some(strategy) => strategy.resolve(req.ctx(), req.method(), req.path(), req.headers())?.map(Arc::new),
            None => None,
        };
        let enhanced_ctx_storage;
        let existing_extensions = req.ctx().extension_state::<crate::state::DispatchExtensions>();
        let needs_merge = resolved_durable.is_some() || (self.app_state.is_some() && existing_extensions.as_ref().and_then(|e| e.app_state.clone()).is_none()) || (self.json_codec.is_some() && existing_extensions.as_ref().and_then(|e| e.json_codec.clone()).is_none()) || (self.default_layout.is_some() && existing_extensions.as_ref().is_none_or(|e| e.default_layout.is_none()));
        let req = if needs_merge {
            let merged = crate::state::DispatchExtensions { app_state: existing_extensions.as_ref().and_then(|e| e.app_state.clone()).or_else(|| self.app_state.clone()), namespaced_state: existing_extensions.as_ref().and_then(|e| e.namespaced_state.clone()).or_else(|| req.namespaced_state()), json_codec: existing_extensions.as_ref().and_then(|e| e.json_codec.clone()).or_else(|| self.json_codec.clone().map(crate::state::JsonCodecHandle)), max_ranges: existing_extensions.as_ref().map_or(0, |e| e.max_ranges), default_layout: existing_extensions.as_ref().and_then(|e| e.default_layout.clone()).or_else(|| self.default_layout.clone()), durable_scope: resolved_durable.or_else(|| existing_extensions.as_ref().and_then(|e| e.durable_scope.clone())) };
            let erased: Arc<dyn std::any::Any + Send + Sync> = Arc::new(merged);
            enhanced_ctx_storage = req.ctx().clone().with_extension_state(erased);
            req.with_ctx_owned(&enhanced_ctx_storage)
        } else { req };
        self.quota_grants = super::quotas::QuotaGrants::default();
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
        let result = match result {
            Err(error) if !call_ctx.cancellation().is_cancelled() && !self.error_renderers.is_empty() => {
                match super::error_chain::render_error_cascade(&self.error_renderers, call_ctx, &error, max_resp) {
                    Ok(Some(output)) => Ok(output),
                    Ok(None) => Err(error),
                    Err(cap_err) => Err(cap_err),
                }
            }
            other => other,
        };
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
        if let Some(output) = self.run_layers_before(req.ctx(), req.headers()).await? {
            return self.finish_output(&req, None, output);
        }
        let mut executed_hooks = BTreeSet::new();
        let ingress_started = self.stage_tracer.as_ref().map(|_| std::time::Instant::now());
        let (_canonical, skip_stages, route, preflight) = match self.resolve_request(&req) {
            Ok(resolved) => {
                self.emit_stage_trace(req.ctx(), "ingress", ingress_started, None);
                resolved
            }
            Err(err) => {
                self.emit_stage_trace(req.ctx(), "ingress", ingress_started, Some(err.code()));
                return self.recover_pre_handler(&req, None, now_ms, err).await;
            }
        };
        let rv = route.as_ref().map(|(pattern, policy)| (pattern.as_ref(), policy));
        #[cfg(feature = "rest")]
        if let Err(err) = super::version_gate::check_route_version(&req, rv.map(|(_, policy)| policy)) {
            return self.recover_pre_handler(&req, rv, now_ms, err).await;
        }
        if let Some(output) = preflight {
            let mut outcome = Ok(output);
            self.run_layers_after(req.ctx(), &mut outcome).await;
            return outcome;
        }
        let pre_started = self.stage_tracer.as_ref().map(|_| std::time::Instant::now());
        let (subject_owned, effective_ctx, idem, mut lease_guard) =
            match self.run_pre_handler(&req, rv, &skip_stages, now_ms, &mut executed_hooks).await {
                Ok(pre_filter::PreHandlerOutcome::Early(output)) => {
                    self.emit_stage_trace(req.ctx(), "pre_handler", pre_started, None);
                    let mut outcome = Ok(output);
                    self.run_layers_after(req.ctx(), &mut outcome).await;
                    return outcome;
                }
                Ok(pre_filter::PreHandlerOutcome::PostAuthErr { effective_ctx, error }) => {
                    self.emit_stage_trace(&effective_ctx, "pre_handler", pre_started, Some(error.code()));
                    let eff_req = req.with_ctx(&effective_ctx);
                    return self.recover_pre_handler(&eff_req, rv, now_ms, error).await;
                }
                Ok(pre_filter::PreHandlerOutcome::Proceed {
                    subject_owned,
                    effective_ctx,
                    idem,
                    lease_guard,
                }) => {
                    self.emit_stage_trace(&effective_ctx, "pre_handler", pre_started, None);
                    (subject_owned, effective_ctx, idem, lease_guard)
                }
                Err(err) => {
                    self.emit_stage_trace(req.ctx(), "pre_handler", pre_started, Some(err.code()));
                    return self.recover_pre_handler(&req, rv, now_ms, err).await;
                }
            };
        let effective_ctx = self.attach_csp_nonce(effective_ctx, rv);
        let mut eff_req = req.with_ctx_owned(&effective_ctx);
        let subject = subject_owned.as_deref();
        let budget = dispatch_budget::dispatch_budget(rv, self.failure_policy, self.timeout_ms);
        let handler_started = self.stage_tracer.as_ref().map(|_| std::time::Instant::now());
        let outcome = self
            .run_intercepted_handler(&mut eff_req, subject, now_ms, budget, rv)
            .await;
        self.emit_stage_trace(
            eff_req.ctx(),
            "handler",
            handler_started,
            outcome.as_ref().err().map(DomainError::code),
        );
        let mut outcome = self.translate(outcome);
        self.apply_error_recoverers(&eff_req, rv.map(|(_, policy)| policy), &mut outcome).await;
        self.run_layers_after(eff_req.ctx(), &mut outcome).await;
        match &outcome {
            Ok(o) => self.complete_idempotency(&idem.key, &idem.fingerprint, o, now_ms), Err(_) => self.release_idempotency(&idem.key),
        }
        if let Some(ref mut lease) = lease_guard { lease.disarm(); }
        self.finish_traced_egress(&eff_req, rv, outcome, now_ms, &mut executed_hooks)
    }

    fn finish_traced_egress(
        &mut self,
        eff_req: &PipelineRequest<'_>,
        rv: Option<(&str, &crate::route_policies::RoutePolicy)>,
        outcome: Result<OperationOutput, DomainError>,
        now_ms: u64,
        executed_hooks: &mut BTreeSet<String>,
    ) -> Result<OperationOutput, DomainError> {
        let egress_started = self.stage_tracer.as_ref().map(|_| std::time::Instant::now());
        if self.allows("egress") {
            if let Some(output) = self.run_stage_hooks("egress", eff_req.ctx(), executed_hooks)? {
                self.emit_stage_trace(eff_req.ctx(), "egress", egress_started, None);
                return self.finish_early(eff_req, rv, output, now_ms);
            }
            self.stages.push(PipelineStage::Egress);
        }
        if let Some(early) = self.run_remaining(eff_req.ctx(), executed_hooks)? {
            self.emit_stage_trace(eff_req.ctx(), "egress", egress_started, None);
            return self.finish_early(eff_req, rv, early, now_ms);
        }
        let output = match self.translate(outcome) {
            Ok(output) => output,
            Err(error) => {
                self.emit_stage_trace(eff_req.ctx(), "egress", egress_started, Some(error.code()));
                return self.finish_chained(rv, error);
            }
        };
        let finished = self.finish_output(eff_req, rv, output);
        self.emit_stage_trace(
            eff_req.ctx(),
            "egress",
            egress_started,
            finished.as_ref().err().map(DomainError::code),
        );
        finished
    }

    fn emit_stage_trace(
        &self,
        ctx: &orion_contracts::CallContext,
        stage: &'static str,
        started: Option<std::time::Instant>,
        error_code: Option<&'static str>,
    ) {
        if let (Some(tracer), Some(t0)) = (&self.stage_tracer, started) {
            let elapsed_ns = u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX);
            tracer.on_stage(
                ctx,
                &super::StageTraceEvent {
                    stage,
                    child: None,
                    elapsed_ns,
                    error_code,
                },
            );
        }
    }
}
