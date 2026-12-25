//! Handler invocation with timeout, bounded retries and breaker accounting.

#[path = "retry_sleep.rs"]
mod retry_sleep;
use retry_sleep::retry_backoff_sleep;
use std::collections::BTreeMap;
use std::sync::Arc;

use orion_contracts::{CallContext, DomainError, ErrorKind, OperationCall, OperationOutput, SchemaDescriptor};
use orion_resilience::{TripPhase, RateLimitDimension, decide};
use orion_runtime::PipelineStage;

use crate::route_policies::RoutePolicy;

use super::dispatch_budget::{DispatchBudget, TimeoutOutcomeKind};
use super::{Pipeline, PipelineRequest};

fn is_json_media_type(content_type: &str) -> bool {
    let media = content_type.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    media == "application/json" || media == "text/json" || media.ends_with("+json")
}

impl Pipeline {
    /// Validates the JSON body against the route body schema, when declared.
    ///
    /// # Errors
    ///
    /// Returns a `422` failed validation (or body-not-JSON) before any
    /// interceptor or handler runs.
    pub(super) fn validate_route_body(
        &self,
        req: &PipelineRequest<'_>,
        route: Option<(&str, &RoutePolicy)>,
    ) -> Result<(), DomainError> {
        let schema = route.and_then(|(_, policy)| policy.body_schema);
        if let Some(schema) = schema {
        // A present non-JSON Content-Type is a media-type mismatch (415);
        // an absent one keeps the lenient parse path below.
        if let Some(content_type) = req.headers().iter().find(|(name, _)| name.eq_ignore_ascii_case("content-type")).map(|(_, value)| value.as_str())
            && !is_json_media_type(content_type)
        {
            return Err(DomainError::new(ErrorKind::UnsupportedMediaType, "VALIDATION_BODY_MEDIA_TYPE", "request body Content-Type is not JSON"));
        }
        let text = core::str::from_utf8(&req.call().payload).map_err(|_err| DomainError::new(ErrorKind::InvalidInput, "VALIDATION_BODY_JSON", "request body is not utf-8"))?;
        let json = match self.effective_json_codec(req.ctx()) {
            Some(codec) => codec.decode(text).map_err(|e| DomainError::with_owned_message(ErrorKind::InvalidInput, "VALIDATION_BODY_JSON", format!("request body is not valid JSON: {e}")))?,
            None => orion_codec::parse_json(text).map_err(|_err| DomainError::new(ErrorKind::InvalidInput, "VALIDATION_BODY_JSON", "request body is not valid JSON"))?,
        };
            orion_codec::validate::validate_json(&json, schema)?;
        }
        if let Some(validator) = self.participant_body_checker() {
            let body = &req.call().payload;
            let header_skip = req.headers().iter().any(|(name, value)| name.eq_ignore_ascii_case("x-skip-body-validation") && value.trim() == "1");
            if matches!(req.method(), "POST" | "PUT" | "PATCH" | "DELETE" | "QUERY") && !body.is_empty() && !header_skip && req.ctx().local("skip_body_validation") != Some("1") {
                validator.validate_body(req.ctx(), body)?;
            }
        }
        Ok(())
    }

    /// Effective codec: pipeline-configured, else the ctx-extension one.
    pub(super) fn effective_json_codec(&self, ctx: &orion_contracts::CallContext) -> Option<std::sync::Arc<dyn orion_codec::JsonCodec>> {
        self.json_codec.clone().or_else(|| ctx.extension_state::<crate::state::DispatchExtensions>().and_then(|ext| ext.json_codec.clone()).map(|h| std::sync::Arc::clone(&h.0)))
    }

    /// Projects a successful output through the route output schema (when configured).
    /// when declared, for the call's projection role.
    ///
    /// Empty payloads pass through untouched; a declared schema with
    /// a non-JSON or unrenderable payload fails closed.
    ///
    /// # Errors
    ///
    /// Returns `EGRESS_PROJECTION_FAILED` when the payload is not
    /// valid JSON for the declared schema or cannot be re-rendered.
    pub(super) fn project_route_output(
        &self,
        req: &PipelineRequest<'_>,
        route: Option<(&str, &RoutePolicy)>,
        mut output: OperationOutput,
    ) -> Result<OperationOutput, DomainError> {
        let Some((_, policy)) = route else {
            return Ok(output);
        };
        crate::respond::attach_early_hints(&mut output, policy);
        let Some(schema) = policy.output_schema else {
            return Ok(output);
        };
        if output.payload.is_empty() {
            return Ok(output);
        }
        let failed = || {
            DomainError::new(
                ErrorKind::Internal,
                "EGRESS_PROJECTION_FAILED",
                "response payload does not match the declared output schema",
            )
        };
        let text =
            core::str::from_utf8(&output.payload).map_err(|_err| failed())?;
        let json = match &self.json_codec { Some(codec) => codec.decode(text).map_err(|_err| failed())?, None => orion_codec::parse_json(text).map_err(|_err| failed())? };
        let projected = orion_codec::project_for_context(&json, schema, req.ctx());
        output.payload = match self.effective_json_codec(req.ctx()) { Some(codec) => codec.encode(&projected).map_err(|_err| failed())?.into_bytes(), None => orion_codec::to_json_string(&projected).map_err(|_err| failed())?.into_bytes() };
        Ok(output)
    }

    /// Validates the raw query string and any form-url-encoded body
    /// against the route schemas, when declared.
    ///
    /// # Errors
    ///
    /// Returns the validator's `422` failed validation before any
    /// interceptor or handler runs.
    pub(super) fn validate_route_query_form(
        req: &PipelineRequest<'_>,
        route: Option<(&str, &RoutePolicy)>,
    ) -> Result<(), DomainError> {
        let Some((_, policy)) = route else {
            return Ok(());
        };
        if let Some(schema) = policy.query_schema {
            let decoded = orion_codec::validate::parse_pairs_strict(req.query())?;
            Self::reject_name_alias_duplicates(&decoded, schema)?;
            let pairs: Vec<(&str, &str)> =
                decoded.iter().map(|(key, value)| (key.as_str(), value.as_str())).collect();
            orion_codec::validate::validate_str_map(pairs, schema)?;
        }
        if let Some(schema) = policy.form_schema {
            let is_form = req.headers().iter().any(|(name, value)| {
                name.eq_ignore_ascii_case("content-type")
                    && value.split(';').next().unwrap_or("").trim().eq_ignore_ascii_case("application/x-www-form-urlencoded")
            });
            if is_form {
                let text = core::str::from_utf8(&req.call().payload).map_err(|_err| {
                    DomainError::new(
                        ErrorKind::InvalidInput,
                        "VALIDATION_BODY_JSON",
                        "request body is not utf-8",
                    )
                })?;
                let decoded = orion_codec::validate::parse_pairs_strict(text)?;
                Self::reject_name_alias_duplicates(&decoded, schema)?;
                let pairs: Vec<(&str, &str)> =
                    decoded.iter().map(|(key, value)| (key.as_str(), value.as_str())).collect();
                orion_codec::validate::validate_str_map(pairs, schema)?;
            } else if matches!(req.method(), "POST" | "PUT" | "PATCH" | "DELETE") {
                return Err(DomainError::new(
                    ErrorKind::UnsupportedMediaType,
                    "VALIDATION_CONTENT_TYPE",
                    "expected application/x-www-form-urlencoded",
                ));
            }
        }
        Ok(())
    }

    fn reject_name_alias_duplicates(
        pairs: &[(String, String)],
        schema: &SchemaDescriptor,
    ) -> Result<(), DomainError> {
        for field in schema.fields {
            if let Some(alias) = field.alias.filter(|alias| *alias != field.name) {
                let has_name = pairs.iter().any(|(key, _)| key == field.name);
                let has_alias = pairs.iter().any(|(key, _)| key == alias);
                if has_name && has_alias {
                    return Err(DomainError::new(
                        ErrorKind::InvalidInput,
                        "VALIDATION_DUPLICATE_PARAM",
                        "duplicate parameter under name and alias",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Builds the terminal 429 output for a pre-auth rate-limit rejection,
    /// with the exact reset taken from the shared limiter that refused it.
    pub(super) fn rate_limited_output(&mut self, req: &PipelineRequest<'_>, now_ms: u64) -> OperationOutput {
        let fallback = match req.client_ip() {
            Some(ip) => RateLimitDimension::Ip.scoped_key(ip),
            None => String::from("global"),
        };
        let key = self.resolved_rate_key(req, fallback);
        let (limit, window_ms, reset_ms) = match &mut self.pre_rate {
            Some(shared) => {
                let limiter = shared.lock();
                (limiter.effective_limit(&key), limiter.window_ms(), limiter.window_resets_in_ms(&key, now_ms))
            }
            None => (0, 60_000, 0),
        };
        let retry_seconds = reset_ms.div_ceil(1_000).max(1);
        let window_seconds = (window_ms / 1_000).max(1);
        let err = DomainError::from(orion_resilience::ResilienceError::RateLimited);
        let mut metadata = BTreeMap::new();
        metadata.insert(String::from("Content-Type"), String::from("application/problem+json"));
        if self.rate_limit_header_mode != super::RateLimitHeaderMode::Suppressed {
            metadata.insert(String::from("RateLimit"), format!("limit={limit}, remaining=0, reset={retry_seconds}"));
            metadata.insert(String::from("RateLimit-Limit"), limit.to_string());
            metadata.insert(String::from("RateLimit-Remaining"), String::from("0"));
            metadata.insert(String::from("RateLimit-Reset"), retry_seconds.to_string());
            metadata.insert(String::from("RateLimit-Policy"), format!("{limit};w={window_seconds};burst={limit}"));
        }
        metadata.insert(String::from("Retry-After"), retry_seconds.to_string());
        OperationOutput { status: 429, payload: crate::http_dispatch::error_body(&err), metadata }
    }

    /// Projects an early-returned output (replay, egress hook
    /// short-circuit, remaining hooks).
    ///
    /// # Errors
    ///
    /// Returns `EGRESS_PROJECTION_FAILED` when projection fails.
    pub(super) fn finish_early(
        &mut self,
        req: &PipelineRequest<'_>,
        route: Option<(&str, &RoutePolicy)>,
        output: OperationOutput,
        _now_ms: u64,
    ) -> Result<OperationOutput, DomainError> {
        match self.project_route_output(req, route, output) {
            Ok(projected) => Ok(projected),
            Err(error) => self.finish_chained(route, error),
        }
    }

    /// Attaches response policies and checks egress ceilings before returning
    /// the served outcome.
    pub(super) fn finish_output(
        &mut self,
        req: &PipelineRequest<'_>,
        route: Option<(&str, &RoutePolicy)>,
        output: OperationOutput,
    ) -> Result<OperationOutput, DomainError> {
        let tail = (|| -> Result<OperationOutput, DomainError> {
            let mut output = self.project_route_output(req, route, output)?;
            self.attach_response_policies(req, route, &mut output)?; self.apply_dynamic_etag(req, &mut output);
            if self.rate_limit_header_mode == super::RateLimitHeaderMode::SuccessAndRejection
                && let Some(grant) = self.quota_grants.precedence()
            {
                output.metadata.entry(String::from("RateLimit-Limit")).or_insert_with(|| grant.limit.to_string());
                output.metadata.entry(String::from("RateLimit-Remaining")).or_insert_with(|| grant.remaining.to_string());
                output.metadata.entry(String::from("RateLimit-Reset")).or_insert_with(|| grant.reset_after_ms.div_ceil(1_000).to_string());
            }
            self.check_uniform_egress(output.payload.len())?;
            self.check_parity()?;
            Ok(output)
        })();
        match tail {
            Ok(finished) => Ok(finished),
            Err(error) => self.finish_chained(route, error),
        }
    }

    /// Offers an error outcome to the registered error recoverers in
    /// reverse registration order; the first consulted recoverer
    /// returning output replaces the outcome.
    pub(super) async fn apply_error_recoverers(
        &self,
        req: &PipelineRequest<'_>,
        outcome: &mut Result<OperationOutput, DomainError>,
    ) {
        if let Err(error) = outcome {
            let mut recovered = None;
            for recoverer in self.participant_error_recoverers().iter().rev() {
                if req.ctx().cancellation().is_cancelled() {
                    break;
                }
                match super::panic_guard::catch_future_labeled("error-recoverer", self.panic_sink(), || {
                    recoverer.try_recover_with_headers(req.ctx(), req.headers(), error)
                })
                .await
                {
                    Ok(value) => recovered = value,
                    Err(panic_err) => {
                        *error = panic_err;
                        break;
                    }
                }
                if recovered.is_some() {
                    break;
                }
            }
            if let Some(output) = recovered {
                *outcome = Ok(output);
            }
        }
    }

    /// Runs interceptor befores, the handler core, and interceptor afters.
    ///
    /// Short-circuits and `before` failures skip permit, breaker, and
    /// uniform charge; the permit is dropped and ingress released
    /// before `after` phases run.
    pub(super) async fn run_intercepted_handler(
        &mut self,
        req: &mut PipelineRequest<'_>,
        subject: Option<&str>,
        now_ms: u64,
        budget: DispatchBudget,
    ) -> Result<OperationOutput, DomainError> {
        if let (Some(slot), Some(sub)) = (&self.subject_slot, subject) && let Ok(mut guard) = slot.lock() {
            *guard = Some(sub.to_owned());
        }
        if self.identity_transport == super::CredentialTransport::QueryTicket && subject.is_some() && let Some(slot) = &self.query_credential_slot {
            slot.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        let effective_ctx_storage;
        let effective_ctx: &CallContext = match subject.filter(|_| req.ctx().authenticated_subject().is_none()) {
            Some(subject) => {
                let principal = orion_contracts::AuthPrincipal::new(subject);
                effective_ctx_storage = req.ctx().clone().with_principal(principal);
                &effective_ctx_storage
            }
            None => req.ctx(),
        };
        let (has_route_match, active_interceptors) = self.active_route_interceptors(req);
        let plain_interceptors = self.participant_interceptors();
        let bypass_unmatched = self.unmatched_skip(req);
        let empty_interceptors: Vec<Arc<dyn crate::interceptor::InvocationInterceptor>> = Vec::new();
        let before = crate::interceptor::run_before_chain(
            if bypass_unmatched {
                &empty_interceptors
            } else if has_route_match {
                &active_interceptors
            } else {
                &plain_interceptors
            },
            effective_ctx,
            req.call(),
            req.headers(),
            self.panic_sink(),
        )
        .await;
        let replaced_ctx_storage = before.ctx;
        let effective_ctx: &CallContext = replaced_ctx_storage.as_ref().unwrap_or(effective_ctx);
        let mut charged = false;
        // Snapshot before the handler may take the owned call: the uniform
        // release below must not re-read a call that is already gone.
        let call_payload_len = req.call().payload.len();
        let mut outcome = if let Some(failure) = before.failure {
            Err(failure)
        } else if let Some(output) = before.short_circuit {
            Ok(output)
        } else {
            match self.acquire_concurrency() {
                Err(error) => Err(error),
                Ok(permit) => {
                    let core = match self.check_selected_breaker(budget.route_template.as_deref(), now_ms, budget.failure_policy) {
                        Ok(Some(output)) => { self.quota_grants.breaker_refused = true; Ok(output) }
                        Err(error) => Err(error),
                        Ok(None) => {
                        self.stages.push(PipelineStage::Handler);
                        if let Err(error) =
                            self.charge_uniform_ingress(req.call().payload.len(), now_ms)
                        {
                            Err(error)
                        } else {
                            charged = true;
                            self.invoke_with_resilience(
                                req,
                                effective_ctx,
                                subject,
                                now_ms,
                                budget,
                            )
                            .await
                        }
                        }
                    };
                    drop(permit);
                    core
                }
            }
        };
        if charged {
            self.release_uniform_ingress(call_payload_len);
        }
        crate::interceptor::run_after_chain(
            if bypass_unmatched {
                &empty_interceptors
            } else if has_route_match {
                &active_interceptors
            } else {
                &plain_interceptors
            },
            before.entered,
            effective_ctx,
            req.call(),
            req.headers(),
            &mut outcome,
            self.panic_sink(),
        )
        .await;
        outcome
    }

    /// Invokes the handler with per-route timeout and bounded retries.
    ///
    /// Only the final outcome is recorded in the breaker, once per logical
    /// call, so retries alone never trip it; retries stop early when the
    /// effective failure policy rejects an open breaker, and the
    /// per-attempt backoff comes from [`orion_resilience::RetryPolicy::delay_for_attempt`].
    pub(super) async fn invoke_with_resilience(
        &mut self,
        req: &mut PipelineRequest<'_>,
        ctx: &CallContext,
        _subject: Option<&str>,
        now_ms: u64,
        budget: DispatchBudget,
    ) -> Result<OperationOutput, DomainError> {
        let mut attempt: u32 = 0;
        // The owned call moves into the first attempt only when nothing can
        // re-read it afterwards: retries need the pristine copy (an invoker
        // may retain or mutate its copy), and interceptors read it in their
        // after-chain. Every other path clones exactly like before.
        let can_take_owned = self.retry.is_none()
            && !self.has_interceptor_participants()
            && req.has_owned_call();
        let mut first_call = if can_take_owned {
            OperationCall { operation: String::new(), payload: Vec::new(), metadata: BTreeMap::new() }
        } else {
            req.call().clone()
        };
        let outcome = loop {
            let empty = || OperationCall { operation: String::new(), payload: Vec::new(), metadata: BTreeMap::new() };
            let call = if attempt == 0 && can_take_owned {
                req.take_call().unwrap_or_else(|| req.call().clone())
            } else if attempt == 0 {
                std::mem::replace(&mut first_call, empty())
            } else {
                req.call().clone()
            };
            let responded = match budget.timeout_ms {
                Some(ms) => {
                    // Fresh child token per attempt: cancelling it on
                    // timeout signals only this attempt's invocation,
                    // never the shared parent context or later retries.
                    let child = ctx.cancellation().child();
                    let attempt_ctx = ctx.clone().with_cancellation(child.clone());
                    match tokio::time::timeout(
                        std::time::Duration::from_millis(ms),
                        super::panic_guard::catch_future_labeled("handler", self.panic_sink(), || req.invoker().invoke(&attempt_ctx, call)),
                    )
                    .await
                    {
                    Ok(Ok(outcome)) => outcome,
                    Ok(Err(panic_err)) => Err(panic_err),
                    Err(_) => {
                        child.cancel();
                        Err(match budget.timeout_kind {
                        TimeoutOutcomeKind::Client408 => DomainError::new(
                            ErrorKind::RequestTimeout,
                            "PIPELINE_CLIENT_TIMEOUT",
                            "client request timeout",
                        ),
                        TimeoutOutcomeKind::Upstream504 => DomainError::new(
                            ErrorKind::Timeout,
                            "PIPELINE_UPSTREAM_TIMEOUT",
                            "upstream response timeout",
                        ),
                        })
                    }
                    }
                },
                None => match super::panic_guard::catch_future_labeled("handler", self.panic_sink(), || req.invoker().invoke(ctx, call)).await {
                    Ok(outcome) => outcome,
                    Err(panic_err) => Err(panic_err),
                },
            };
            let server_failure = matches!(&responded, Err(error) if error.kind().http_status() >= 500);
            if !server_failure { break responded; }
            let has_route_breaker = budget
                .route_template
                .as_deref()
                .is_some_and(|template| self.route_breakers.contains_key(template));
            let selected = if has_route_breaker { budget.route_template.as_deref().and_then(|template| self.route_breakers.get_mut(template)) } else { None };
            let state = selected
                .or(self.breaker.as_mut())
                .map_or(TripPhase::Closed, |shared| shared.lock().state());
            if decide(state, budget.failure_policy).is_err() {
                break responded;
            }
            let failure_status = responded.as_ref().err().map_or(0, |error| error.kind().http_status());
            match retry_backoff_sleep(self, failure_status, attempt, req.method(), ctx.cancellation(), now_ms).await {
                Some(()) => {
                    attempt = attempt.saturating_add(1);
                }
                None => break responded,
            }
        };
        // Per-logical-call accounting: breaker accounting sees the final
        // outcome once; quota refunds are decided once at `invoke` exit.
        self.record_breaker_for(budget.route_template.as_deref(), &outcome, now_ms);
        outcome
    }
}
