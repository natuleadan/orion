//! Deterministic exponential-backoff reconnection state machine (`wasm32`/`no_std` safe).

use orion_contracts::EntropySource;

/// Deterministic exponential-backoff reconnection state machine (`wasm32`/`no_std` safe).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconnectStateMachine {
    base_delay_ms: u64,
    max_delay_ms: u64,
    max_attempts: u32,
    attempts: u32,
    last_heartbeat_ms: Option<u64>,
    last_event_seq: Option<u64>,
}

impl ReconnectStateMachine {
    /// Creates a new [`ReconnectStateMachine`].
    #[must_use]
    pub const fn new(base_delay_ms: u64, max_delay_ms: u64, max_attempts: u32) -> Self {
        Self {
            base_delay_ms,
            max_delay_ms,
            max_attempts,
            attempts: 0,
            last_heartbeat_ms: None,
            last_event_seq: None,
        }
    }

    /// Advances attempt counter and returns the next capped backoff delay in milliseconds.
    pub const fn next_delay_ms(&mut self) -> Option<u64> {
        if self.attempts >= self.max_attempts {
            return None;
        }
        let shift = if self.attempts > 30 { 30 } else { self.attempts };
        self.attempts += 1;
        let raw = self.base_delay_ms.saturating_mul(1_u64 << shift);
        Some(if raw > self.max_delay_ms {
            self.max_delay_ms
        } else {
            raw
        })
    }

    /// Returns `true` while another reconnection attempt is still allowed.
    #[must_use]
    pub const fn has_budget(&self) -> bool {
        self.attempts < self.max_attempts
    }

    /// Resets attempt counter after a healthy connection.
    pub const fn reset(&mut self) {
        self.attempts = 0;
    }

    /// Records a successful heartbeat (e.g. a `pong` frame) for liveness tracking.
    pub const fn note_heartbeat(&mut self, now_ms: u64) {
        self.last_heartbeat_ms = Some(now_ms);
    }

    /// Returns `true` once a heartbeat has been recorded.
    #[must_use]
    pub const fn has_heartbeat(&self) -> bool {
        self.last_heartbeat_ms.is_some()
    }

    /// Returns `true` when a recorded heartbeat is older than `timeout_ms`.
    ///
    /// A machine with no recorded heartbeat stays fresh until the first
    /// heartbeat is observed; staleness is then measured from that timestamp
    /// with `saturating_sub`.
    #[must_use]
    pub const fn is_stale(&self, now_ms: u64, timeout_ms: u64) -> bool {
        match self.last_heartbeat_ms {
            Some(last) => now_ms.saturating_sub(last) > timeout_ms,
            None => false,
        }
    }

    /// Suspends reconnection while the circuit breaker is open; reset the attempts when it closes.
    pub const fn note_breaker_open(&mut self) {
        self.attempts = self.max_attempts;
    }

    /// Advances the backoff with `+/-25%` equal jitter drawn from `entropy`.
    ///
    /// Returns `None` when the attempt budget is exhausted, mirroring the plain backoff.
    pub fn next_delay_with_jitter_ms(
        &mut self,
        entropy: &mut impl EntropySource,
    ) -> Option<u64> {
        let base = self.next_delay_ms()?;
        let mut buf = [0_u8; 8];
        entropy.fill_bytes(&mut buf);
        let quarter = base / 4;
        let span = quarter.saturating_mul(2).saturating_add(1);
        let jitter = u64::from_le_bytes(buf) % span;
        let jittered = base.saturating_sub(quarter).saturating_add(jitter);
        Some(if jittered > self.max_delay_ms { self.max_delay_ms } else { jittered })
    }

    /// Records the last processed event sequence cursor for stream resumption.
    pub const fn note_event_seq(&mut self, seq: u64) {
        self.last_event_seq = Some(seq);
    }

    /// Returns the last recorded event sequence cursor, if any.
    #[must_use]
    pub const fn last_event_seq(&self) -> Option<u64> {
        self.last_event_seq
    }

    /// Clears the recorded event sequence cursor.
    pub const fn clear_event_seq(&mut self) {
        self.last_event_seq = None;
    }
}
