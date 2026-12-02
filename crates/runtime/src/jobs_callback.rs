//! HMAC webhook callback dispatch honouring `&CallContext`.

use std::collections::BTreeMap;

use orion_contracts::{
    CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind, OperationCall,
    OutboundHttpPort, ProjectionRole, ReadConsistency, TenantScope,
};
use orion_crypto::{SecretBox, hmac_sha256};
use orion_resilience::{TripPhase, CallOutcome, TripGate};

use crate::jobs::JobQueue;

impl JobQueue {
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
                    if attempt >= max_retries || breaker.state() == TripPhase::Open {
                        return Err(DomainError::new(
                            ErrorKind::Unavailable,
                            "JOB_CALLBACK_UNAVAILABLE",
                            "callback unavailable",
                        ));
                    }
                    attempt += 1;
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
                    if attempt >= max_retries || breaker.state() == TripPhase::Open {
                        return Err(err);
                    }
                    attempt += 1;
                }
            }
        }
    }
}
