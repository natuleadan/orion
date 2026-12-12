//! Cooperative query deadline enforced by the in-memory driver.

use alloc::sync::Arc;

use orion_contracts::{DomainError, ErrorKind, MonotonicClockPort};

/// Pluggable millisecond clock shared by a driver.
pub(crate) type SharedClock = Arc<dyn MonotonicClockPort + Send + Sync>;

/// Deadline derived from `QuerySpec::timeout_ms` (`0` disables it).
pub(crate) struct QueryDeadline {
    clock: Option<SharedClock>,
    start_ms: u64,
    limit_ms: u64,
    #[cfg(feature = "std")]
    started: std::time::Instant,
}

impl QueryDeadline {
    /// Starts a deadline of `limit_ms` measured on `clock` (or the host clock under `std`).
    pub(crate) fn start(clock: Option<&SharedClock>, limit_ms: u64) -> Self {
        Self {
            start_ms: clock.map_or(0, |source| source.now_ms()),
            clock: clock.cloned(),
            limit_ms,
            #[cfg(feature = "std")]
            started: std::time::Instant::now(),
        }
    }

    #[expect(
        clippy::unnecessary_wraps,
        reason = "no_std builds without an injected clock return None"
    )]
    fn elapsed_ms(&self) -> Option<u64> {
        if let Some(clock) = &self.clock {
            return Some(clock.now_ms().saturating_sub(self.start_ms));
        }
        #[cfg(feature = "std")]
        {
            Some(u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX))
        }
        #[cfg(not(feature = "std"))]
        None
    }

    /// Fails with a typed timeout once the budget is spent.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Timeout`] (`ORION_DATA_QUERY_TIMEOUT`) when elapsed time reaches the budget.
    pub(crate) fn check(&self) -> Result<(), DomainError> {
        if self.limit_ms == 0 {
            return Ok(());
        }
        match self.elapsed_ms() {
            Some(elapsed) if elapsed >= self.limit_ms => Err(DomainError::new(
                ErrorKind::Timeout,
                "ORION_DATA_QUERY_TIMEOUT",
                "query execution exceeded timeout_ms",
            )),
            _ => Ok(()),
        }
    }
}
