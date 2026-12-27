//! Handler invocation with per-route timeout, bounded retries and breaker accounting.

use std::collections::BTreeMap;

use orion_contracts::{CallContext, DomainError, ErrorKind, OperationCall, OperationOutput};
use orion_resilience::{TripPhase, decide};

use super::dispatch_budget::{DispatchBudget, TimeoutOutcomeKind};
use super::retry_sleep::retry_backoff_sleep;
use super::{Pipeline, PipelineRequest};

impl Pipeline {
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
            let failure_status = match &responded {
                Ok(output) if matches!(output.status, 408 | 429) || output.status >= 500 => Some(output.status),
                Err(error) => {
                    let status = error.kind().http_status();
                    (matches!(status, 408 | 429) || status >= 500).then_some(status)
                }
                _ => None,
            };
            let Some(failure_status) = failure_status else { break responded; };
            if failure_status >= 500 {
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
            }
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
