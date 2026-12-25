//! Deterministic retransmission backoff with bounded jitter.

use crate::session::PqSession;

/// Base delay in milliseconds for the first retransmission.
pub const BASE_DELAY_MS: u64 = 50;
/// Maximum delay in milliseconds.
pub const MAX_DELAY_MS: u64 = 8_000;

/// Caller-chosen retransmission backoff bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackoffPolicy {
    /// Delay in milliseconds for the first retransmission.
    pub base_delay_ms: u64,
    /// Maximum delay in milliseconds.
    pub max_delay_ms: u64,
}

impl Default for BackoffPolicy {
    fn default() -> Self {
        Self { base_delay_ms: BASE_DELAY_MS, max_delay_ms: MAX_DELAY_MS }
    }
}

impl BackoffPolicy {
    /// Replaces the base delay in milliseconds.
    #[must_use]
    pub const fn with_base_delay_ms(mut self, base_delay_ms: u64) -> Self {
        self.base_delay_ms = base_delay_ms;
        self
    }

    /// Replaces the maximum delay in milliseconds.
    #[must_use]
    pub const fn with_max_delay_ms(mut self, max_delay_ms: u64) -> Self {
        self.max_delay_ms = max_delay_ms;
        self
    }
}

/// Returns the next retransmission delay for an attempt.
///
/// The jitter is derived from a caller-supplied seed so retries are
/// reproducible in tests and differ across sessions.
#[must_use]
pub fn next_delay_ms(attempt: u32, seed: u64) -> u64 {
    next_delay_ms_with_policy(attempt, seed, &BackoffPolicy::default())
}

/// Returns the next retransmission delay under an explicit policy.
///
/// # Errors
///
/// Infallible; the policy bounds the result to `max_delay_ms`.
#[must_use]
pub fn next_delay_ms_with_policy(attempt: u32, seed: u64, policy: &BackoffPolicy) -> u64 {
    let shift = attempt.min(8);
    let base = policy.base_delay_ms.saturating_mul(1_u64 << shift).min(policy.max_delay_ms);
    let mixed = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 32;
    let low = u32::try_from(mixed & 0xffff_ffff).unwrap_or(0);
    let jitter = u64::from(low & 0x3f);
    base.saturating_add(jitter).min(policy.max_delay_ms)
}

/// Sans-I/O retransmission schedule bound to a session's deterministic delay.
#[derive(Debug, Clone, Copy)]
pub struct RetransmitPolicy<'a> {
    session: &'a PqSession,
    policy: BackoffPolicy,
}

impl<'a> RetransmitPolicy<'a> {
    /// Binds a schedule to a session without owning any transport state.
    #[must_use]
    pub const fn new(session: &'a PqSession) -> Self {
        Self { session, policy: BackoffPolicy { base_delay_ms: BASE_DELAY_MS, max_delay_ms: MAX_DELAY_MS } }
    }

    /// Sets the backoff bounds used by [`Self::next_delay_ms`].
    #[must_use]
    pub const fn with_backoff_policy(mut self, policy: BackoffPolicy) -> Self {
        self.policy = policy;
        self
    }

    /// Returns the next delay from the session's `retry_delay_ms` schedule.
    #[must_use]
    pub fn next_delay_ms(&self, attempt: u32) -> u64 {
        next_delay_ms_with_policy(attempt, self.session.backoff_seed(), &self.policy)
    }

    /// Returns the bound session.
    #[must_use]
    pub const fn session(&self) -> &'a PqSession {
        self.session
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hybrid;
    use crate::session::SessionRole;
    use alloc::vec::Vec;
    use orion_contracts::MonotonicClockPort;
    use orion_pq::fake::CounterEntropy;

    struct Clock;

    impl MonotonicClockPort for Clock {
        fn now_ms(&self) -> u64 {
            10
        }
    }

    #[test]
    fn delays_grow_and_are_bounded() {
        let first = next_delay_ms(0, 7);
        let later = next_delay_ms(4, 7);
        assert!(later >= first, "monotonic across attempts");
        assert!(next_delay_ms(20, 7) <= MAX_DELAY_MS, "bounded");
    }

    #[test]
    fn jitter_is_deterministic_and_varies() {
        assert_eq!(next_delay_ms(1, 11), next_delay_ms(1, 11), "deterministic");
        assert_ne!(next_delay_ms(1, 11), next_delay_ms(1, 12), "distinct seeds");
    }

    #[test]
    fn retransmit_policy_uses_the_session_schedule_without_transport() {
        let mut client_entropy = CounterEntropy::new(71);
        let (hello, _state) = hybrid::start(&mut client_entropy).expect("hello");
        let mut server_entropy = CounterEntropy::new(72);
        let (reply, keys) = hybrid::respond(&hello, &mut server_entropy).expect("reply");
        let transcript = hybrid::transcript_hash(&hello, &reply);
        let session = PqSession::from_handshake(
            &keys,
            SessionRole::Client,
            &Clock,
            1_000,
            hybrid::session_id(&transcript),
        );
        let policy = RetransmitPolicy::new(&session);
        let delays: Vec<u64> = (0..4).map(|attempt| policy.next_delay_ms(attempt)).collect();
        let expected: Vec<u64> = (0..4).map(|attempt| session.retry_delay_ms(attempt)).collect();
        assert_eq!(delays, expected, "policy delegates to session backoff");
        assert!(delays.windows(2).all(|pair| pair[1] >= pair[0]), "monotonic schedule");
        assert_eq!(policy.session().state(), crate::session::SessionState::Active, "no transport side effects");
    }
}
