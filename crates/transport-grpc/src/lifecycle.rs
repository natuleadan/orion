//! gRPC call lifecycle state machine, non-destructive deadline registry, and `grpc-timeout` ns parser.

use std::vec::Vec;

use orion_contracts::CancellationToken;

use crate::status::GrpcStatus;

const MAX_TIMEOUT_DIGITS: usize = 8;

/// Lifecycle phase of a single gRPC call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RpcStreamStage {
    /// Call is open for both sending and receiving.
    Open,
    /// Local outbound side has half-closed; awaiting completion.
    HalfClosed,
    /// Call finished cleanly (outbound closed before any late cancel signals).
    Finished,
    /// Call terminated by cancellation or deadline expiry.
    Cancelled(CancelReason),
}

/// Cause of an active gRPC call cancellation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CancelReason {
    /// Peer sent `RST_STREAM(CANCEL)`.
    ClientReset,
    /// Call deadline elapsed before completion.
    DeadlineExceeded,
    /// Framing or protocol violation terminated the call.
    ProtocolError,
    /// Underlying transport disconnected.
    Disconnect,
}

/// Single-call lifecycle guard enforcing finish-before-cancel ordering.
///
/// Once [`Self::finish`] runs, outbound sends are permanently closed and subsequent
/// [`Self::cancel`] events become no-ops so finished calls never fire late cancel hooks.
#[derive(Debug, Clone)]
pub struct CallLifecycle {
    phase: RpcStreamStage,
    token: CancellationToken,
}

impl CallLifecycle {
    /// Creates an open call lifecycle linked to `token`.
    #[must_use]
    pub const fn new(token: CancellationToken) -> Self {
        Self {
            phase: RpcStreamStage::Open,
            token,
        }
    }

    /// Returns the current lifecycle phase.
    #[must_use]
    pub const fn phase(&self) -> RpcStreamStage {
        self.phase
    }

    /// Returns `true` when outbound messages may still be queued.
    #[must_use]
    pub const fn can_send(&self) -> bool {
        matches!(self.phase, RpcStreamStage::Open)
    }

    /// Transitions an open call to [`RpcStreamStage::HalfClosed`].
    pub fn half_close(&mut self) {
        if matches!(self.phase, RpcStreamStage::Open) {
            self.phase = RpcStreamStage::HalfClosed;
        }
    }

    /// Completes the call cleanly, closing outbound sends before any late cancel signal.
    pub fn finish(&mut self) {
        if matches!(self.phase, RpcStreamStage::Open | RpcStreamStage::HalfClosed) {
            self.phase = RpcStreamStage::Finished;
        }
    }

    /// Cancels an active call with `reason`, firing its [`CancellationToken`].
    ///
    /// Returns `false` if the call was already [`RpcStreamStage::Finished`] or [`RpcStreamStage::Cancelled`].
    pub fn cancel(&mut self, reason: CancelReason) -> bool {
        if !matches!(self.phase, RpcStreamStage::Open | RpcStreamStage::HalfClosed) {
            return false;
        }
        self.phase = RpcStreamStage::Cancelled(reason);
        self.token.cancel();
        true
    }
}

#[derive(Debug, Clone)]
struct DeadlineEntry {
    call_id: u64,
    deadline_ms: u64,
    token: CancellationToken,
}

/// Non-destructive active-call deadline registry.
///
/// Sweeping expired deadlines cancels only overdue calls and leaves sibling streams untouched.
#[derive(Debug, Default)]
pub struct DeadlineRegistry {
    entries: Vec<DeadlineEntry>,
}

impl DeadlineRegistry {
    /// Creates an empty deadline registry.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Registers `call_id` with monotonic `deadline_ms` and its [`CancellationToken`].
    pub fn register(&mut self, call_id: u64, deadline_ms: u64, token: CancellationToken) {
        self.entries.push(DeadlineEntry {
            call_id,
            deadline_ms,
            token,
        });
    }

    /// Removes `call_id` when the call completes normally.
    pub fn complete(&mut self, call_id: u64) -> bool {
        if let Some(pos) = self.entries.iter().position(|e| e.call_id == call_id) {
            let _ = self.entries.swap_remove(pos);
            return true;
        }
        false
    }

    /// Cancels and removes every call with `deadline_ms <= now_ms`, returning expired call IDs.
    pub fn sweep_expired(&mut self, now_ms: u64) -> Vec<u64> {
        let mut expired = Vec::new();
        let mut idx = 0_usize;
        while idx < self.entries.len() {
            if self.entries[idx].deadline_ms <= now_ms {
                let entry = self.entries.swap_remove(idx);
                entry.token.cancel();
                expired.push(entry.call_id);
            } else {
                idx += 1;
            }
        }
        expired
    }

    /// Returns the number of active tracked deadlines.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no deadlines are tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Parses a gRPC `grpc-timeout` header into exact nanoseconds per the gRPC HTTP/2 spec.
///
/// Enforces 1..=8 ASCII decimal digits followed by a single unit (`n`, `u`, `m`, `S`, `M`, `H`).
///
/// # Errors
///
/// Returns [`GrpcStatus::InvalidArgument`] on syntax violations, >8 digits, or overflow.
pub fn parse_grpc_timeout_ns(header: &str) -> Result<u64, GrpcStatus> {
    if header.len() < 2 || !header.is_ascii() {
        return Err(GrpcStatus::InvalidArgument);
    }
    let (digits, unit) = header.split_at(header.len() - 1);
    if digits.is_empty()
        || digits.len() > MAX_TIMEOUT_DIGITS
        || !digits.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(GrpcStatus::InvalidArgument);
    }
    let amount: u64 = digits.parse().map_err(|_e| GrpcStatus::InvalidArgument)?;
    let mult: u64 = match unit {
        "n" => 1,
        "u" => 1_000,
        "m" => 1_000_000,
        "S" => 1_000_000_000,
        "M" => 60_000_000_000,
        "H" => 3_600_000_000_000,
        _ => return Err(GrpcStatus::InvalidArgument),
    };
    amount.checked_mul(mult).ok_or(GrpcStatus::InvalidArgument)
}

#[cfg(test)]
mod tests {
    use orion_contracts::CancellationToken;
    use super::{CallLifecycle, RpcStreamStage, CancelReason, DeadlineRegistry, parse_grpc_timeout_ns};
    use crate::status::GrpcStatus;

    #[test]
    fn finish_closes_outbound_and_ignores_late_cancel_while_registry_isolates_siblings() {
        let tok = CancellationToken::new();
        let mut life = CallLifecycle::new(tok.clone());
        assert!(life.can_send());
        life.finish();
        assert!(!life.can_send());
        assert!(!life.cancel(CancelReason::ClientReset), "finished call must ignore late cancel");
        assert!(!tok.is_cancelled());
        assert_eq!(life.phase(), RpcStreamStage::Finished);

        let mut reg = DeadlineRegistry::new();
        let fast = CancellationToken::new();
        let slow = CancellationToken::new();
        reg.register(1, 100, fast.clone());
        reg.register(2, 500, slow.clone());

        let expired = reg.sweep_expired(150);
        assert_eq!(expired, vec![1]);
        assert!(fast.is_cancelled(), "expired call cancelled");
        assert!(!slow.is_cancelled(), "sibling stream untouched");
        assert_eq!(reg.len(), 1);
    }

    #[test]
    fn parses_sub_millisecond_timeouts_and_enforces_eight_digit_cap() {
        assert_eq!(parse_grpc_timeout_ns("500u"), Ok(500_000));
        assert_eq!(parse_grpc_timeout_ns("250n"), Ok(250));
        assert_eq!(parse_grpc_timeout_ns("12S"), Ok(12_000_000_000));
        assert_eq!(parse_grpc_timeout_ns("123456789m"), Err(GrpcStatus::InvalidArgument));
    }
}
