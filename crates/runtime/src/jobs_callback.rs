//! HMAC webhook callback dispatch honouring `&CallContext`.

use std::collections::BTreeMap;

use orion_contracts::{
    BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind, OperationCall,
    OutboundHttpPort, ProjectionRole, ReadConsistency, TenantScope,
};
use orion_crypto::{SecretBox, hmac_sha256};
use orion_resilience::{TripPhase, CallOutcome, TripGate};

use crate::jobs::JobQueue;

/// Delay sink between callback retry attempts. Runtime owns this
/// trait because the runtime crate carries no timer dependency of
/// its own; composition roots may inject an async timer, tests may
/// record delays without waiting.
pub trait CallbackDelay: Send + Sync {
    /// Resolves after `delay_ms`, abandoning the wait early when
    /// `ctx` is cancelled.
    fn wait<'a>(&'a self, delay_ms: u64, ctx: &'a CallContext) -> BoxFuture<'a, ()>;
}

/// Default delay sink: bounded thread sleeps in slices of at most
/// 10 ms, checking the context token between slices. Job delays are
/// short and off the request hot path; composition roots wanting a
/// fully async timer inject their own sink.
#[derive(Debug, Clone, Copy, Default)]
pub struct ThreadCallbackDelay;

impl CallbackDelay for ThreadCallbackDelay {
    fn wait<'a>(&'a self, delay_ms: u64, ctx: &'a CallContext) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let mut remaining = delay_ms;
            while remaining > 0 && !ctx.cancellation().is_cancelled() {
                let step = remaining.min(10);
                std::thread::sleep(std::time::Duration::from_millis(step));
                remaining -= step;
            }
        })
    }
}

/// Default retry agenda for callbacks: 100 ms doubling per attempt,
/// capped at 5 s per wait.
#[must_use]
pub const fn callback_retry_delay_ms(attempt: u32) -> u64 {
    let shift = if attempt > 6 { 6 } else { attempt };
    let scaled = 100_u64.saturating_mul(1_u64 << shift);
    if scaled > 5_000 { 5_000 } else { scaled }
}

impl JobQueue {
    /// Replaces the delay sink used between callback retry attempts.
    #[must_use]
    pub fn with_callback_delay(mut self, delay: std::sync::Arc<dyn CallbackDelay>) -> Self {
        self.callback_delay = delay;
        self
    }

    /// Installs the predicate consulted before each callback retry
    /// (the historical status/error signals apply when unset).
    #[must_use]
    pub fn with_retry_predicate(mut self, predicate: orion_resilience::RetryPredicateFn) -> Self {
        self.callback_predicate = Some(predicate);
        self
    }

    fn job_retry_allows(predicate: Option<&orion_resilience::RetryPredicateFn>, signal: orion_resilience::RetrySignal) -> bool {
        predicate.is_none_or(|predicate| {
            predicate.should_retry(&orion_resilience::RetryContext {
                signal,
                method_class: orion_resilience::RetryMethodClass::Unknown,
            })
        })
    }

    async fn wait_with_sink(sink: &dyn CallbackDelay, attempt: u32, ctx: &CallContext) -> Result<(), DomainError> {
        sink.wait(callback_retry_delay_ms(attempt), ctx).await;
        if ctx.cancellation().is_cancelled() {
            return Err(DomainError::new(ErrorKind::Cancelled, "JOB_CALLBACK_CANCELLED", "callback cancelled between attempts"));
        }
        Ok(())
    }

    /// Delivers a callback honouring `ctx` cancellation.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when cancelled, SSRF/breaker rejects, or HTTP fails.
    #[expect(clippy::too_many_arguments, reason = "callback dispatch needs id/secret/payload/http/clock/retries")]
    pub async fn dispatch_callback_with_ctx(
        &mut self,
        ctx: &CallContext,
        id: &str,
        hmac_secret: &[u8],
        payload: &[u8],
        http: &dyn OutboundHttpPort,
        now_ms: u64,
        max_retries: u32,
    ) -> Result<Vec<u8>, DomainError> {
        if ctx.cancellation().is_cancelled() {
            return Err(DomainError::new(
                ErrorKind::Cancelled,
                "JOB_CALLBACK_CANCELLED",
                "callback cancelled before dispatch",
            ));
        }
        self.dispatch_callback_inner(ctx, id, hmac_secret, payload, http, now_ms, max_retries)
            .await
    }

    /// Delivers a callback with a default context (compat wrapper).
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when SSRF/breaker rejects or HTTP fails.
    pub async fn dispatch_callback(
        &mut self,
        id: &str,
        hmac_secret: &[u8],
        payload: &[u8],
        http: &dyn OutboundHttpPort,
        now_ms: u64,
        max_retries: u32,
    ) -> Result<Vec<u8>, DomainError> {
        let ctx = CallContext::new(
            TenantScope::Global,
            CorrelationId::default(),
            CancellationToken::new(),
            ReadConsistency::Primary,
            ProjectionRole::default(),
        );
        self.dispatch_callback_with_ctx(&ctx, id, hmac_secret, payload, http, now_ms, max_retries)
            .await
    }

    #[expect(clippy::too_many_arguments, reason = "inner dispatch threads ctx through")]
    async fn dispatch_callback_inner(
        &mut self,
        ctx: &CallContext,
        id: &str,
        hmac_secret: &[u8],
        payload: &[u8],
        http: &dyn OutboundHttpPort,
        now_ms: u64,
        max_retries: u32,
    ) -> Result<Vec<u8>, DomainError> {
        let Some(url) = self.jobs.get(id).and_then(|r| r.callback_url.clone()) else {
            return Err(DomainError::new(
                ErrorKind::NotFound,
                "JOB_NO_CALLBACK",
                "job has no callback url",
            ));
        };
        self.ssrf.validate_url(&url).map_err(DomainError::from)?;
        let target_key = url.split('/').nth(2).unwrap_or("unknown").to_string();
        let breaker = self
            .breakers
            .entry(target_key)
            .or_insert_with(|| TripGate::new(3, 30_000));
        breaker.allow(now_ms, Some(&self.observer)).map_err(DomainError::from)?;
        let delay_sink = std::sync::Arc::clone(&self.callback_delay);
        let callback_predicate = self.callback_predicate.clone();

        let guarded = SecretBox::from_slice(hmac_secret);
        let sig = guarded.with_exposed(|secret| hmac_sha256(secret, payload));
        let mut sig_hex = String::with_capacity(64);
        for byte in sig {
            let _ = core::fmt::Write::write_fmt(&mut sig_hex, format_args!("{byte:02x}"));
        }
        let header_val = format!("sha256={sig_hex}");
        let mut attempt = 0_u32;
        loop {
            let mut metadata = BTreeMap::new();
            metadata.insert(String::from("x-orion-signature"), header_val.clone());
            let call = OperationCall {
                operation: url.clone(),
                payload: payload.to_vec(),
                metadata,
            };
            match http.send(ctx, call).await {
                Ok(out) if out.status == 429 || out.status >= 500 => {
                    breaker.record_outcome(CallOutcome::ServerFailure, now_ms, Some(&self.observer));
                    if attempt >= max_retries
                        || breaker.state() == TripPhase::Open
                        || !Self::job_retry_allows(callback_predicate.as_ref(), orion_resilience::RetrySignal::Status(out.status))
                    {
                        return Err(DomainError::new(
                            ErrorKind::Unavailable,
                            "JOB_CALLBACK_UNAVAILABLE",
                            "callback unavailable",
                        ));
                    }
                    let waited_attempt = attempt;
                    attempt += 1;
                    Self::wait_with_sink(delay_sink.as_ref(), waited_attempt, ctx).await?;
                }
                Ok(out) if out.status >= 400 => {
                    breaker.record_outcome(CallOutcome::ClientError, now_ms, Some(&self.observer));
                    return Err(DomainError::new(
                        ErrorKind::InvalidInput,
                        "JOB_CALLBACK_REJECTED",
                        "callback rejected",
                    ));
                }
                Ok(out) => {
                    breaker.record_outcome(CallOutcome::Success, now_ms, Some(&self.observer));
                    return Ok(out.payload);
                }
                Err(err) if err.kind() == ErrorKind::InvalidInput || err.kind() == ErrorKind::Forbidden => {
                    breaker.record_outcome(CallOutcome::ClientError, now_ms, Some(&self.observer));
                    return Err(err);
                }
                Err(err) => {
                    breaker.record_outcome(CallOutcome::ServerFailure, now_ms, Some(&self.observer));
                    if attempt >= max_retries
                        || breaker.state() == TripPhase::Open
                        || !Self::job_retry_allows(callback_predicate.as_ref(), orion_resilience::RetrySignal::Transport(err.kind()))
                    {
                        return Err(err);
                    }
                    let waited_attempt = attempt;
                    attempt += 1;
                    Self::wait_with_sink(delay_sink.as_ref(), waited_attempt, ctx).await?;
                }
            }
        }
    }
}
