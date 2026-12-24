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
 /// Client error (`4xx`); never trips the circuit breaker.
    ClientError,
 /// Server/transport failure (`5xx`/timeout/connect); counts toward trip threshold.
    ServerFailure,
}

/// Outcome of a call guarded by [`TripGate::call_isolated`].
#[cfg(feature = "std")]
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
#[must_use]
pub enum IsolatedCall<T> {
    /// The protected call returned `value`.
    Completed(T),
    /// The circuit rejected the call before invocation.
    Rejected(ResilienceError),
    /// The protected call panicked; its payload is deliberately discarded.
    Panicked,
}

/// Observer invoked on breaker state transitions.
pub trait BreakerObserver: Send + Sync {
 /// Called whenever the breaker transitions between states.
    fn on_transition(&self, from: TripPhase, to: TripPhase);
}

/// Atomic transition counter implementing [`BreakerObserver`].
///
/// Requires `target_has_atomic = "ptr"`. Records the current state plus the
/// total transition count without locking, so multi-subscriber fan-out and
/// schedulers share one auditable observer.
#[cfg(target_has_atomic = "ptr")]
#[derive(Debug, Default)]
pub struct TransitionCounter {
    state: core::sync::atomic::AtomicU8,
    transitions_total: core::sync::atomic::AtomicU32,
}

#[cfg(target_has_atomic = "ptr")]
impl TransitionCounter {
    /// Creates a zeroed counter (`Closed`, 0 transitions).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the last observed state (`Closed` = 0, `Open` = 1, `ProbingTrip` = 2).
    #[must_use]
    pub fn state(&self) -> TripPhase {
        match self.state.load(core::sync::atomic::Ordering::Relaxed) {
            1 => TripPhase::Open,
            2 => TripPhase::ProbingTrip,
            _ => TripPhase::Closed,
        }
    }

    /// Returns the total observed transitions.
    #[must_use]
    pub fn transitions_total(&self) -> u32 {
        self.transitions_total.load(core::sync::atomic::Ordering::Relaxed)
    }
}

#[cfg(target_has_atomic = "ptr")]
impl BreakerObserver for TransitionCounter {
    fn on_transition(&self, _from: TripPhase, to: TripPhase) {
        let code = match to {
            TripPhase::Closed => 0,
            TripPhase::Open => 1,
            TripPhase::ProbingTrip => 2,
        };
        self.state.store(code, core::sync::atomic::Ordering::Relaxed);
        self.transitions_total.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
}

/// Tumbling-window policy: open when at least `min_requests` outcomes were
/// recorded in the current window and the failure ratio reaches `ratio_permille`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TumblingPolicy {
    /// Minimum outcomes in the window before the ratio can trip the breaker.
    pub min_requests: u32,
    /// Failure ratio in permille (`500` = 50 %) that trips the breaker.
    pub ratio_permille: u32,
    /// Window length in milliseconds; a zero value disables window rollover.
    pub window_ms: u64,
}

/// Admission lease for one half-open probe, sealed with the
/// breaker generation at admission. Recording an outcome with a
/// ticket from an older generation is a no-op, so a slow probe
/// cannot move a state it did not start in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeLease {
    generation: u64,
}

impl ProbeLease {
    /// Returns the breaker generation this ticket was issued under.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }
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
    tumbling: Option<TumblingPolicy>,
    window_start_ms: u64,
    window_requests: u32,
    window_failures: u32,
    probe_in_flight: bool,
    generation: u64,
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
            tumbling: None,
            window_start_ms: 0,
            window_requests: 0,
            window_failures: 0,
            probe_in_flight: false,
            generation: 0,
        }
    }

 /// Installs the tumbling-window policy (minimum requests + failure ratio).
    #[must_use]
    pub fn with_tumbling_policy(mut self, policy: TumblingPolicy) -> Self {
        self.tumbling = Some(policy);
        self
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
        self.admit(now_ms, observer).map(|_probe| ())
    }

    /// Returns the current generation, advanced by every transition.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Admits one half-open probe and seals it in a [`ProbeLease`].
    ///
    /// # Errors
    ///
    /// Returns [`ResilienceError::GateLatched`] when no probe may start.
    pub fn try_begin_probe(&mut self, now_ms: u64, observer: Option<&dyn BreakerObserver>) -> Result<ProbeLease, ResilienceError> {
        if self.admit(now_ms, observer)? {
            Ok(ProbeLease { generation: self.generation })
        } else {
            Err(ResilienceError::GateLatched)
        }
    }

    /// Records a probe outcome only when `ticket` belongs to the
    /// current generation. Returns whether the outcome was applied.
    pub fn record_probe_outcome(&mut self, ticket: ProbeLease, outcome: CallOutcome, now_ms: u64, observer: Option<&dyn BreakerObserver>) -> bool {
        if ticket.generation != self.generation {
            return false;
        }
        self.record_outcome(outcome, now_ms, observer);
        true
    }

    /// Releases the probe slot only when `ticket` belongs to the
    /// current generation. Returns whether the slot was released.
    pub fn release_probe_lease(&mut self, ticket: ProbeLease) -> bool {
        if ticket.generation != self.generation {
            return false;
        }
        self.probe_in_flight = false;
        true
    }

    fn admit(&mut self, now_ms: u64, observer: Option<&dyn BreakerObserver>) -> Result<bool, ResilienceError> {
        if self.state == TripPhase::Open {
            if now_ms.saturating_sub(self.opened_at_ms) >= self.cooldown_ms {
                self.transition(TripPhase::ProbingTrip, observer);
                self.probe_in_flight = true;
                return Ok(true);
            }
            return Err(ResilienceError::GateLatched);
        }
        if self.state == TripPhase::ProbingTrip {
            if self.probe_in_flight {
                return Err(ResilienceError::GateLatched);
            }
            self.probe_in_flight = true;
            return Ok(true);
        }
        Ok(false)
    }

 /// Returns whether a half-open probe is currently admitted.
    #[must_use]
    pub const fn probe_in_flight(&self) -> bool {
        self.probe_in_flight
    }

 /// Releases the half-open probe slot without recording an outcome.
 ///
 /// Pair this with an admitted probe whose call never reached
 /// [`Self::record_outcome`] (for example a timed-out future): without
 /// release the slot would stay occupied and every later call would be
 /// rejected as a concurrent probe.
    pub fn release_probe(&mut self) {
        self.probe_in_flight = false;
    }

 /// Returns the configured cooldown window in milliseconds.
    #[must_use]
    pub const fn cooldown_ms(&self) -> u64 {
        self.cooldown_ms
    }

 /// Returns when the circuit last opened, in the caller's timestamp domain.
    #[must_use]
    pub const fn opened_at_ms(&self) -> u64 {
        self.opened_at_ms
    }

 /// Opens the circuit at `now_ms` without recording a call outcome.
    ///
    /// Reopening an already open circuit only refreshes `opened_at_ms`;
    /// no duplicate transition is recorded.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_resilience::{TripPhase, TripGate};
    ///
    /// let mut breaker = TripGate::new(3, 1_000);
    /// breaker.open(100, None);
    /// assert_eq!(breaker.state(), TripPhase::Open);
    /// assert_eq!(breaker.transitions_total(), 1);
    /// ```
    pub fn open(&mut self, now_ms: u64, observer: Option<&dyn BreakerObserver>) {
        self.probe_in_flight = false;
        self.opened_at_ms = now_ms;
        if self.state != TripPhase::Open {
            self.transition(TripPhase::Open, observer);
        }
    }

 /// Records the outcome of a call (`ClientError` never opens the breaker).
    pub fn record_outcome(
        &mut self,
        outcome: CallOutcome,
        now_ms: u64,
        observer: Option<&dyn BreakerObserver>,
    ) {
        self.probe_in_flight = false;
        self.roll_window(now_ms);
        match outcome {
            CallOutcome::Success => {
                self.window_requests = self.window_requests.saturating_add(1);
                self.consecutive_failures = 0;
                if self.state != TripPhase::Closed {
                    self.transition(TripPhase::Closed, observer);
                }
            }
            CallOutcome::ClientError => {
                self.window_requests = self.window_requests.saturating_add(1);
            }
            CallOutcome::ServerFailure => {
                self.window_requests = self.window_requests.saturating_add(1);
                self.window_failures = self.window_failures.saturating_add(1);
                if self.state == TripPhase::ProbingTrip {
                    self.opened_at_ms = now_ms;
                    self.transition(TripPhase::Open, observer);
                    return;
                }
                if self.tumbling_tripped() {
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

    fn roll_window(&mut self, now_ms: u64) {
        let Some(policy) = self.tumbling else { return };
        if policy.window_ms == 0 { return; }
        if now_ms.saturating_sub(self.window_start_ms) >= policy.window_ms {
            self.window_start_ms = now_ms;
            self.window_requests = 0;
            self.window_failures = 0;
        }
    }

    fn tumbling_tripped(&self) -> bool {
        let Some(policy) = self.tumbling else { return false };
        if self.window_requests < policy.min_requests.max(1) {
            return false;
        }
        let failures = u64::from(self.window_failures) * 1_000;
        let threshold = u64::from(policy.ratio_permille) * u64::from(self.window_requests);
        failures >= threshold
    }

    /// Runs `call` with panic isolation and records its outcome in the breaker.
    ///
    /// `catch_unwind` is confined to this one boundary: a panic from the
    /// protected call becomes [`IsolatedCall::Panicked`] and is counted as a
    /// server failure, so no unwind passes through the breaker state itself.
    /// The assertion is scoped to the closure only; breaker state is mutated
    /// after unwinding. On targets built with `panic = "abort"` no catch occurs.
    ///
    /// # Errors
    ///
    /// Returns [`IsolatedCall::Rejected`] with [`ResilienceError::GateLatched`]
    /// when the circuit does not permit the call at `now_ms`.
    #[cfg(feature = "std")]
    pub fn call_isolated<T>(
        &mut self,
        now_ms: u64,
        observer: Option<&dyn BreakerObserver>,
        call: impl FnOnce() -> T,
    ) -> IsolatedCall<T> {
        if let Err(err) = self.allow(now_ms, observer) {
            return IsolatedCall::Rejected(err);
        }
        // AssertUnwindSafe applies only to the guarded call, not to shared state.
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(call)) {
            Ok(value) => {
                self.record_outcome(CallOutcome::Success, now_ms, observer);
                IsolatedCall::Completed(value)
            }
            Err(_panic) => {
                self.record_outcome(CallOutcome::ServerFailure, now_ms, observer);
                IsolatedCall::Panicked
            }
        }
    }

 /// Returns recorded state transitions for diagnostics.
    pub fn transitions(&self) -> &[(TripPhase, TripPhase)] {
        &self.transitions
    }

    /// Returns the number of recorded state transitions.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_resilience::TripGate;
    ///
    /// let breaker = TripGate::new(2, 1_000);
    /// assert_eq!(breaker.transitions_total(), 0);
    /// ```
    #[must_use]
    pub fn transitions_total(&self) -> usize {
        self.transitions.len()
    }

    fn transition(&mut self, to: TripPhase, observer: Option<&dyn BreakerObserver>) {
        let from = self.state;
        self.state = to;
        self.generation = self.generation.saturating_add(1);
        self.transitions.push((from, to));
        if let Some(obs) = observer {
            obs.on_transition(from, to);
        }
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::{TripPhase, CallOutcome, TripGate, IsolatedCall, TumblingPolicy};
    use crate::error::ResilienceError;

    #[test]
    fn panic_is_isolated_and_trips_the_breaker() {
        let mut breaker = TripGate::new(1, 1_000);
        let panicked = breaker.call_isolated(0, None, || -> u32 { panic!("guarded call failed") });
        assert!(matches!(panicked, IsolatedCall::Panicked));
        assert_eq!(breaker.state(), TripPhase::Open);
        assert_eq!(breaker.transitions(), &[(TripPhase::Closed, TripPhase::Open)]);

        let mut invoked = false;
        let rejected = breaker.call_isolated(10, None, || {
            invoked = true;
            1_u32
        });
        assert_eq!(rejected, IsolatedCall::Rejected(ResilienceError::GateLatched));
        assert!(!invoked, "rejected calls must not invoke the closure");
        assert_eq!(breaker.transitions_total(), 1);

        let recovered = breaker.call_isolated(1_000, None, || 7_u32);
        assert_eq!(recovered, IsolatedCall::Completed(7));
        assert_eq!(breaker.state(), TripPhase::Closed);
        assert_eq!(breaker.transitions_total(), 3);
    }

    #[test]
    fn tumbling_window_trips_only_at_minimum_and_ratio() {
        let policy = TumblingPolicy { min_requests: 4, ratio_permille: 500, window_ms: 60_000 };
        let mut breaker = TripGate::new(100, 30_000).with_tumbling_policy(policy);
        for at in [0_u64, 1, 2] {
            breaker.record_outcome(CallOutcome::ServerFailure, at, None);
            assert_eq!(breaker.state(), TripPhase::Closed, "below the minimum never trips");
        }
        breaker.record_outcome(CallOutcome::ServerFailure, 3, None);
        assert_eq!(breaker.state(), TripPhase::Open, "4/4 failures at 100% trips the tumbling window");

        let mut mixed = TripGate::new(100, 30_000).with_tumbling_policy(policy);
        for (at, outcome) in [(0_u64, CallOutcome::ServerFailure), (1, CallOutcome::Success), (2, CallOutcome::ServerFailure), (3, CallOutcome::Success)] {
            mixed.record_outcome(outcome, at, None);
        }
        assert_eq!(mixed.state(), TripPhase::Closed, "50% at the ratio boundary with successes does not trip early");
    }

    #[test]
    fn release_probe_frees_the_half_open_slot() {
        let mut breaker = TripGate::new(1, 1_000);
        breaker.open(0, None);
        assert!(breaker.allow(1_000, None).is_ok(), "probe admitted after cooldown");
        assert!(breaker.probe_in_flight(), "probe slot marked in flight");
        assert!(breaker.allow(1_000, None).is_err(), "concurrent probe rejected while in flight");
        breaker.release_probe();
        assert!(!breaker.probe_in_flight(), "released slot is free");
        assert!(breaker.allow(1_000, None).is_ok(), "released slot admits a new probe");
    }

    #[test]
    fn half_open_probe_is_single_flight() {
        let mut breaker = TripGate::new(1, 1_000);
        breaker.open(0, None);
        assert!(breaker.allow(1_000, None).is_ok(), "first probe admitted after cooldown");
        assert!(breaker.allow(1_000, None).is_err(), "concurrent probe rejected while one is in flight");
        breaker.record_outcome(CallOutcome::Success, 1_000, None);
        assert_eq!(breaker.state(), TripPhase::Closed, "successful probe closes the circuit");
        assert!(breaker.allow(1_001, None).is_ok(), "normal traffic resumes after the probe");
    }
}
