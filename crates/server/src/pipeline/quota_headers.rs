//! Rate-limit rejection headers shared by the quota stages.

use std::collections::BTreeMap;

use orion_contracts::{DomainError, ErrorKind, OperationOutput};

/// Typed quota rejection carried from a limiter to its terminal output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RateLimited {
    /// Exact wait until the quota admits again.
    pub retry_after_ms: u64,
    /// Effective permit limit of the denying limiter.
    pub limit: u64,
    /// Permits still available when the rejection was decided.
    pub remaining: u64,
}

/// Short typed result for the post-auth quota checks (no message parsing downstream).
pub(crate) type QuotaResult<T> = Result<T, RateLimited>;

/// Builds the `429` rejection error for the post-auth quota stages.
pub(crate) fn rate_limited_rejection(rejection: RateLimited) -> DomainError {
    let retry_seconds = rejection.retry_after_ms.div_ceil(1_000).max(1);
    DomainError::with_owned_message(
        ErrorKind::RateLimited,
        "RES_RATE_LIMITED",
        format!("rate limit exceeded; retry after {retry_seconds}s"),
    )
}

/// Renders the terminal `429` output from a typed quota rejection.
/// `Suppressed` omits the `RateLimit-*` family (Retry-After stays).
pub(crate) fn rate_limited_output_typed(
    rejection: RateLimited,
    mode: crate::pipeline::RateLimitHeaderMode,
) -> OperationOutput {
    let error = rate_limited_rejection(rejection);
    let retry_seconds = rejection.retry_after_ms.div_ceil(1_000).max(1);
    let mut metadata = BTreeMap::new();
    metadata.insert(String::from("Content-Type"), String::from("application/problem+json"));
    metadata.insert(String::from("Retry-After"), retry_seconds.to_string());
    if mode != crate::pipeline::RateLimitHeaderMode::Suppressed {
        metadata.insert(String::from("RateLimit-Limit"), rejection.limit.to_string());
        metadata.insert(String::from("RateLimit-Remaining"), rejection.remaining.to_string());
        metadata.insert(String::from("RateLimit-Reset"), retry_seconds.to_string());
    }
    OperationOutput { status: 429, payload: crate::http_dispatch::error_body(&error), metadata }
}

/// Renders the terminal `503` output for an open route circuit breaker.
pub(crate) fn circuit_open_output(error: &DomainError, retry_after_ms: u64) -> OperationOutput {
    let retry_seconds = retry_after_ms.div_ceil(1_000).max(1);
    let mut metadata = BTreeMap::new();
    metadata.insert(String::from("Content-Type"), String::from("application/problem+json"));
    metadata.insert(String::from("Retry-After"), retry_seconds.to_string());
    OperationOutput { status: 503, payload: crate::http_dispatch::error_body(error), metadata }
}


// Route-keyed breaker helpers live with the quota headers (same stage family).

use orion_resilience::CallOutcome;

use super::Pipeline;

/// RAII lease for one admitted half-open breaker probe.
///
/// Arming happens when a call wins the single half-open slot; recording the
/// call outcome disarms it. If the pipeline is dropped first (for example a
/// timed-out future), `Drop` releases the slot so the breaker cannot wedge
/// in half-open with a probe nobody will ever record.
pub(super) struct BreakerProbeGuard {
    slot: Option<std::sync::Arc<std::sync::Mutex<orion_resilience::TripGate>>>,
}

impl BreakerProbeGuard {
    pub(super) fn armed(slot: std::sync::Arc<std::sync::Mutex<orion_resilience::TripGate>>) -> Self {
        Self { slot: Some(slot) }
    }

    pub(super) fn disarm(&mut self) {
        self.slot = None;
    }
}

impl Drop for BreakerProbeGuard {
    fn drop(&mut self) {
        if let Some(slot) = self.slot.take() && let Ok(mut breaker) = slot.lock() {
            breaker.release_probe();
        }
    }
}

impl Pipeline {
    pub(super)fn record_breaker_for(
        &mut self,
        route_template: Option<&str>,
        outcome: &Result<OperationOutput, DomainError>,
        now_ms: u64,
    ) {
        let selected = match route_template {
            Some(template) => self.route_breakers.get_mut(template),
            None => None,
        };
        let shared = selected.or(self.breaker.as_mut());
        if let Some(shared) = shared {
            let mut breaker = shared.lock();
            let call_outcome = match outcome {
                Ok(out) if out.status >= 500 => CallOutcome::ServerFailure,
                Ok(_) => CallOutcome::Success,
                Err(err) if err.kind().http_status() < 500 => CallOutcome::ClientError,
                Err(_) => CallOutcome::ServerFailure,
            };
            breaker.record_outcome(call_outcome, now_ms, self.breaker_observer.as_deref());
        }
        if let Some(mut guard) = self.breaker_probe.take() {
            guard.disarm();
        }
    }

}

#[cfg(test)]
mod tests {
    use super::{circuit_open_output, rate_limited_output_typed, RateLimited};
    use orion_contracts::DomainError;

    #[test]
    fn rate_limit_headers_use_ceiling_seconds() {
        let rejection = RateLimited { retry_after_ms: 1_500, limit: 60, remaining: 0 };
        let output = rate_limited_output_typed(rejection, crate::pipeline::RateLimitHeaderMode::RejectionOnly);
        assert_eq!(output.status, 429, "rate limit maps to 429");
        assert_eq!(output.metadata.get("Retry-After").map(String::as_str), Some("2"), "1500ms ceils to 2s");
        assert_eq!(output.metadata.get("RateLimit-Limit").map(String::as_str), Some("60"), "limit rendered");
        assert_eq!(output.metadata.get("RateLimit-Remaining").map(String::as_str), Some("0"), "remaining rendered");
        assert_eq!(output.metadata.get("RateLimit-Reset").map(String::as_str), Some("2"), "reset rendered");
    }

    #[test]
    fn circuit_open_output_uses_503_and_retry_after() {
        let error = DomainError::from(orion_resilience::ResilienceError::GateLatched);
        let output = circuit_open_output(&error, 1_500);
        assert_eq!(output.status, 503, "open circuit maps to 503");
        assert_eq!(output.metadata.get("Retry-After").map(String::as_str), Some("2"), "1500ms ceils to 2s");
    }
}
