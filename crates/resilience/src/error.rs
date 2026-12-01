//! Error taxonomy for `orion-resilience`.

use core::fmt;

use orion_contracts::{DomainError, ErrorKind};

/// Resilience and traffic-shaping errors.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ResilienceError {
 /// Circuit breaker is open and rejecting requests.
    GateLatched,
 /// Rate limit window exhausted.
    RateLimited,
 /// Concurrent bulkhead permit limit reached.
    BulkheadFull,
 /// Dynamic egress/ingress bandwidth quota exceeded.
    BandwidthExceeded,
 /// In-flight streaming memory budget exceeded.
    MemoryBudgetExceeded,
 /// Idempotency key is currently executing in flight.
    IdempotencyInFlight,
 /// Idempotency key reused with a different request fingerprint.
    IdempotencyConflict,
 /// Brute-force lock active for this `(endpoint, actor)`.
    BruteForceLocked,
 /// Batch size of zero cannot make progress.
    InvalidBatchSize,
}

impl fmt::Display for ResilienceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GateLatched => f.write_str("circuit breaker is open"),
            Self::RateLimited => f.write_str("rate limit exceeded"),
            Self::BulkheadFull => f.write_str("bulkhead concurrency limit reached"),
            Self::BandwidthExceeded => f.write_str("bandwidth quota exceeded"),
            Self::MemoryBudgetExceeded => f.write_str("stream memory budget exceeded"),
            Self::IdempotencyInFlight => f.write_str("idempotency request already in flight"),
            Self::IdempotencyConflict => f.write_str("idempotency key payload mismatch"),
            Self::BruteForceLocked => f.write_str("endpoint temporarily locked after failures"),
            Self::InvalidBatchSize => f.write_str("invalid batch size"),
        }
    }
}

impl core::error::Error for ResilienceError {}

impl From<ResilienceError> for DomainError {
    fn from(err: ResilienceError) -> Self {
        let (kind, code, msg) = match err {
            ResilienceError::GateLatched => {
                (ErrorKind::Unavailable, "RES_CIRCUIT_OPEN", "circuit breaker is open")
            }
            ResilienceError::RateLimited => {
                (ErrorKind::RateLimited, "RES_RATE_LIMITED", "rate limit exceeded")
            }
            ResilienceError::BulkheadFull => {
                (ErrorKind::Unavailable, "RES_BULKHEAD_FULL", "bulkhead limit reached")
            }
            ResilienceError::BandwidthExceeded => {
                (ErrorKind::RateLimited, "RES_BANDWIDTH_EXCEEDED", "bandwidth quota exceeded")
            }
            ResilienceError::MemoryBudgetExceeded => {
                (ErrorKind::Unavailable, "RES_MEMORY_BUDGET", "stream memory budget exceeded")
            }
            ResilienceError::IdempotencyInFlight => {
                (ErrorKind::Conflict, "RES_IDEMPOTENCY_IN_FLIGHT", "request already in flight")
            }
            ResilienceError::IdempotencyConflict => {
                (ErrorKind::Conflict, "RES_IDEMPOTENCY_CONFLICT", "idempotency fingerprint mismatch")
            }
            ResilienceError::BruteForceLocked => {
                (ErrorKind::RateLimited, "RES_BRUTE_FORCE_LOCKED", "actor temporarily locked")
            }
            ResilienceError::InvalidBatchSize => {
                (ErrorKind::InvalidInput, "RES_INVALID_BATCH_SIZE", "invalid batch size")
            }
        };
        Self::new(kind, code, msg)
    }
}

#[cfg(test)]
mod tests {
    use super::ResilienceError;

    #[test]
    fn resilience_error_implements_core_error_unconditionally() {
        fn assert_core_error<T: core::error::Error>() {}
        assert_core_error::<ResilienceError>();
    }
}
