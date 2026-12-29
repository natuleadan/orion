//! Deterministic fault injection for harness-owned ports.

use std::collections::BTreeMap;
use std::sync::Mutex;

use orion_contracts::{
    BoxFuture, CallContext, DomainError, ErrorKind, OperationCall, OperationOutput, OutboundHttpPort,
};

use super::TestHarness;

/// Single deterministic fault action produced by a [`FaultSchedule`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum FaultAction {
    /// Allow the operation to succeed normally.
    #[default]
    Pass,
    /// Fail with `ErrorKind::Unavailable` (connection cut).
    Cut,
    /// Fail with `ErrorKind::Timeout`.
    Timeout,
    /// Truncate response payload to at most `keep` bytes.
    Truncate {
        /// Maximum surviving bytes.
        keep: usize,
    },
    /// Panic to test unwind boundaries.
    Panic,
}

/// Scripted or seeded deterministic fault sequence shared across harness ports.
#[derive(Debug, Clone)]
pub struct FaultSchedule {
    actions: Vec<FaultAction>,
    seed_state: Option<(u64, u8, u8)>,
    cursor: usize,
}

impl FaultSchedule {
    /// Creates a scripted schedule replaying `actions` in order (then `Pass`).
    #[must_use]
    pub const fn from_actions(actions: Vec<FaultAction>) -> Self {
        Self {
            actions,
            seed_state: None,
            cursor: 0,
        }
    }

    /// Creates a deterministic seeded schedule injecting `Cut` (`cut_pct`%) and
    /// `Truncate` (`truncate_pct`%) faults reproducibly from `seed`.
    #[must_use]
    pub const fn from_seed(seed: u64, cut_pct: u8, truncate_pct: u8) -> Self {
        Self {
            actions: Vec::new(),
            seed_state: Some((seed, cut_pct, truncate_pct)),
            cursor: 0,
        }
    }

    /// Advances the schedule and returns the next deterministic [`FaultAction`].
    pub fn next_action(&mut self) -> FaultAction {
        if let Some((ref mut state, cut_pct, trunc_pct)) = self.seed_state {
            *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = *state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            let roll = u8::try_from(z % 100).unwrap_or(0);
            if roll < cut_pct {
                return FaultAction::Cut;
            }
            if roll < cut_pct.saturating_add(trunc_pct) {
                return FaultAction::Truncate {
                    keep: usize::try_from((z >> 8) % 16).unwrap_or(0),
                };
            }
            return FaultAction::Pass;
        }
        let action = self.actions.get(self.cursor).copied().unwrap_or(FaultAction::Pass);
        self.cursor = self.cursor.saturating_add(1);
        action
    }
}

/// Fault applied by a harness port at a deterministic call index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum HarnessFault {
    /// No fault: payloads pass through unchanged.
    #[default]
    None,
    /// Drops the connection at `at_call`.
    Cut {
        /// One-based call index that fails.
        at_call: u64,
    },
    /// Returns only the first `keep` bytes at `at_call`.
    Truncate {
        /// One-based call index that truncates.
        at_call: u64,
        /// How many initial bytes survive truncation.
        keep: usize,
    },
    /// Panics at `at_call` for unwind-boundary tests.
    Panic {
        /// One-based call index that panics.
        at_call: u64,
    },
}

/// Port that applies a configured [`HarnessFault`] on demand.
#[derive(Debug)]
pub struct FaultInjectingPort {
    fault: HarnessFault,
    calls: Mutex<u64>,
}

impl FaultInjectingPort {
    /// Creates a port that applies `fault` from its first call.
    #[must_use]
    pub const fn new(fault: HarnessFault) -> Self {
        Self {
            fault,
            calls: Mutex::new(0),
        }
    }

    /// Returns the number of calls observed so far.
    ///
    /// # Panics
    ///
    /// Panics if the call counter lock is poisoned.
    #[must_use]
    pub fn calls(&self) -> u64 {
        *self.calls.lock().expect("fault port call counter poisoned")
    }

    /// Processes `payload` according to the injected fault plan.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`Unavailable`) when the plan cuts the call.
    ///
    /// # Panics
    ///
    /// Panics with the call index when the plan injects a panic.
    #[expect(clippy::panic_in_result_fn, reason = "injected panic is the deterministic fault under test")]
    pub fn apply(&self, payload: &[u8]) -> Result<Vec<u8>, DomainError> {
        let call = {
            let mut counter = self.calls.lock().map_err(|_poisoned| {
                DomainError::new(ErrorKind::Unavailable, "HARNESS_FAULT_LOCK", "fault port lock poisoned")
            })?;
            *counter = counter.saturating_add(1);
            *counter
        };
        match self.fault {
            HarnessFault::Cut { at_call } if call == at_call => Err(DomainError::new(
                ErrorKind::Unavailable,
                "HARNESS_FAULT_CUT",
                "injected connection cut",
            )),
            HarnessFault::Truncate { at_call, keep } if call == at_call => {
                Ok(payload[..keep.min(payload.len())].to_vec())
            }
            HarnessFault::Panic { at_call } if call == at_call => {
                panic!("injected harness panic at call {call}")
            }
            _ => Ok(payload.to_vec()),
        }
    }
}

impl OutboundHttpPort for FaultInjectingPort {
    fn send<'a>(
        &'a self,
        _ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            let payload = self.apply(&call.payload)?;
            Ok(OperationOutput {
                status: 200,
                payload,
                metadata: BTreeMap::new(),
            })
        })
    }
}

impl TestHarness {
    /// Installs a deterministic fault plan for ports created by this harness.
    #[must_use]
    pub const fn with_fault(mut self, fault: HarnessFault) -> Self {
        self.fault = fault;
        self
    }

    /// Creates a fresh [`FaultInjectingPort`] carrying this harness's plan.
    #[must_use]
    pub fn fault_port(&self) -> FaultInjectingPort {
        FaultInjectingPort::new(self.fault)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn harness_faults_cut_truncate_and_panic_at_fixed_calls() {
        let cut = TestHarness::new()
            .with_fault(HarnessFault::Cut { at_call: 1 })
            .fault_port();
        assert_eq!(cut.apply(b"payload").unwrap_err().code(), "HARNESS_FAULT_CUT");
        assert_eq!(cut.calls(), 1);

        let truncated = TestHarness::new()
            .with_fault(HarnessFault::Truncate { at_call: 2, keep: 3 })
            .fault_port();
        assert_eq!(truncated.apply(b"payload").expect("first call"), b"payload");
        assert_eq!(truncated.apply(b"payload").expect("truncated call"), b"pay");
        assert_eq!(truncated.calls(), 2);

        let panicking = TestHarness::new()
            .with_fault(HarnessFault::Panic { at_call: 1 })
            .fault_port();
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| panicking.apply(b"x")));
        assert!(outcome.is_err(), "injected panic reaches the unwind boundary");
    }

    #[test]
    fn fault_port_implements_the_shared_outbound_port() {
        let port = TestHarness::new()
            .with_fault(HarnessFault::Truncate { at_call: 1, keep: 2 })
            .fault_port();
        let ctx = TestHarness::pre_cancelled_context();
        let call = OperationCall {
            operation: String::from("op"),
            payload: b"payload".to_vec(),
            metadata: BTreeMap::new(),
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("current-thread runtime");
        let output = rt.block_on(port.send(&ctx, call)).expect("port output");
        assert_eq!(output.payload, b"pa");
        assert_eq!(output.status, 200);
    }
}
