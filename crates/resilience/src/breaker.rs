//! Circuit breaker (`4xx` never trips breaker) and observer hook.

use alloc::vec::Vec;

use crate::error::ResilienceError;

/// Circuit breaker state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "canonical 3-state circuit breaker")]
pub enum TripPhase {
    /// Normal traffic allowed.
    Closed,
    /// Failing fast until cooldown expires.
    Open,
    /// Probing downstream health with a single trial.
    ProbingTrip,
}

/// Outcome classification passed into [`TripGate::record_outcome`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "exhaustive outcome classification")]
pub enum CallOutcome {
    /// Successful response (`2xx`/`3xx`).
    Success,
    /// Client error (`4xx`) — never trips the circuit breaker.
    ClientError,
    /// Server/transport failure (`5xx`/timeout/connect) — counts toward trip threshold.
    ServerFailure,
}

/// Observer invoked on breaker state transitions.
pub trait BreakerObserver: Send + Sync {
    /// Called whenever the breaker transitions between states.
    fn on_transition(&self, from: TripPhase, to: TripPhase);
}

/// Deterministic `no_std` circuit breaker driven by explicit millisecond timestamps.
#[derive(Debug, Clone)]
pub struct TripGate {
    state: TripPhase,
    failure_threshold: u32,
    cooldown_ms: u64,
    consecutive_failures: u32,
    opened_at_ms: u64,
    transitions: Vec<(TripPhase, TripPhase)>,
}

impl TripGate {
    /// Creates a new [`TripGate`].
    pub const fn new(failure_threshold: u32, cooldown_ms: u64) -> Self {
        Self {
            state: TripPhase::Closed,
            failure_threshold,
            cooldown_ms,
            consecutive_failures: 0,
            opened_at_ms: 0,
            transitions: Vec::new(),
        }
    }

    /// Returns the current [`TripPhase`].
    pub const fn state(&self) -> TripPhase {
        self.state
    }

    /// Checks whether a request is permitted at `now_ms`.
    ///
    /// # Errors
    ///
    /// Returns [`ResilienceError::GateLatched`] if open and cooldown has not elapsed.
    pub fn allow(&mut self, now_ms: u64, observer: Option<&dyn BreakerObserver>) -> Result<(), ResilienceError> {
        if self.state == TripPhase::Open {
            if now_ms.saturating_sub(self.opened_at_ms) >= self.cooldown_ms {
                self.transition(TripPhase::ProbingTrip, observer);
                return Ok(());
            }
            return Err(ResilienceError::GateLatched);
        }
        Ok(())
    }

    /// Records the outcome of a call (`ClientError` never opens the breaker).
    pub fn record_outcome(
        &mut self,
        outcome: CallOutcome,
        now_ms: u64,
        observer: Option<&dyn BreakerObserver>,
    ) {
        match outcome {
            CallOutcome::Success => {
                self.consecutive_failures = 0;
                if self.state != TripPhase::Closed {
                    self.transition(TripPhase::Closed, observer);
                }
            }
            CallOutcome::ClientError => {}
            CallOutcome::ServerFailure => {
                if self.state == TripPhase::ProbingTrip {
                    self.opened_at_ms = now_ms;
                    self.transition(TripPhase::Open, observer);
                    return;
                }
                self.consecutive_failures = self.consecutive_failures.saturating_add(1);
                if self.consecutive_failures >= self.failure_threshold && self.state == TripPhase::Closed {
                    self.opened_at_ms = now_ms;
                    self.transition(TripPhase::Open, observer);
                }
            }
        }
    }

    /// Returns recorded state transitions for diagnostics.
    pub fn transitions(&self) -> &[(TripPhase, TripPhase)] {
        &self.transitions
    }

    fn transition(&mut self, to: TripPhase, observer: Option<&dyn BreakerObserver>) {
        let from = self.state;
        self.state = to;
        self.transitions.push((from, to));
        if let Some(obs) = observer {
            obs.on_transition(from, to);
        }
    }
}
