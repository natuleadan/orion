//! Failure policy applied when a circuit breaker rejects the primary path.

use crate::breaker::TripPhase;
use crate::error::ResilienceError;

/// Behavior when the breaker rejects a request.
///
/// # Examples
///
/// ```
/// use orion_resilience::FailurePolicy;
///
/// assert_ne!(FailurePolicy::FailOpen, FailurePolicy::FailClosed);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FailurePolicy {
    /// Allow a fallback path when the breaker is open.
    FailOpen,
    /// Reject the request when the breaker is open.
    FailClosed,
}

/// Applies `policy` for `state`, deciding whether a fallback may run.
///
/// # Errors
///
/// Returns [`ResilienceError::GateLatched`] when the breaker is open and the
/// policy is [`FailurePolicy::FailClosed`].
///
/// # Examples
///
/// ```
/// use orion_resilience::{TripPhase, FailurePolicy, decide};
///
/// assert!(decide(TripPhase::Open, FailurePolicy::FailOpen).is_ok());
/// assert!(decide(TripPhase::Open, FailurePolicy::FailClosed).is_err());
/// ```
pub fn decide(
    state: TripPhase,
    policy: FailurePolicy,
) -> Result<(), ResilienceError> {
    if state == TripPhase::Open && matches!(policy, FailurePolicy::FailClosed) {
        return Err(ResilienceError::GateLatched);
    }
    Ok(())
}
