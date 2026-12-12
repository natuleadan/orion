//! Fixed-interval adapter over the no-catch-up [`Scheduler`].
//!
//! [`IntervalJob`] bundles a job name and period so consumers do
//! not hand-roll slot arithmetic: the first tick arms the job,
//! later ticks evaluate against the injected [`Clock`], and due
//! ticks delegate to the scheduler's slot gate under a
//! distributed lock. Missed periods are skipped, never caught up:
//! when a tick fires late, the next due time is recomputed from
//! that moment, so a long pause produces at most one firing.

use orion_contracts::{Clock, DistributedLockPort, DomainError};

use crate::scheduler::{OverlapPolicy, Scheduler};

/// One fixed-interval job evaluated against a [`Scheduler`].
pub struct IntervalJob {
    name: String,
    period_ms: u64,
    next_due_ms: Option<u64>,
}

impl IntervalJob {
    /// Creates a job firing every `period_ms` milliseconds.
    ///
    /// A zero period is clamped to one millisecond so slot
    /// arithmetic stays well-defined; the first tick only arms
    /// the job (the first firing follows one full period).
    #[must_use]
    pub fn new(name: impl Into<String>, period_ms: u64) -> Self {
        Self { name: name.into(), period_ms: period_ms.max(1), next_due_ms: None }
    }

    /// Returns the job name the scheduler slots are keyed by.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the firing period in milliseconds.
    #[must_use]
    pub const fn period_ms(&self) -> u64 {
        self.period_ms
    }

    /// Returns the next due time in milliseconds, or `None` before
    /// the first tick arms the job.
    #[must_use]
    pub const fn next_due_ms(&self) -> Option<u64> {
        self.next_due_ms
    }

    /// Evaluates the job at the current clock time.
    ///
    /// Returns `Ok(true)` exactly when the scheduler admits a run
    /// for this period slot. Running-state obligation: a due tick
    /// under [`OverlapPolicy::SkipIfRunning`] marks the job
    /// running in the scheduler; the caller must call
    /// `scheduler.mark_finished(name)` when the work finishes or
    /// is abandoned, or later periods stay blocked.
    ///
    /// A due tick that the gate denies (paused, shut down,
    /// overlapping, lock denied or lock error) is not retried in
    /// that period: the next due time has already advanced, in
    /// line with the no-catch-up contract of the module.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] from the clock or distributed lock.
    pub async fn tick(
        &mut self,
        scheduler: &mut Scheduler,
        clock: &dyn Clock,
        overlap: OverlapPolicy,
        lock: &dyn DistributedLockPort,
    ) -> Result<bool, DomainError> {
        let now_ms = u64::try_from(clock.now_millis().max(0)).unwrap_or(0);
        let Some(due_ms) = self.next_due_ms else {
            self.next_due_ms = Some(now_ms.saturating_add(self.period_ms));
            return Ok(false);
        };
        if now_ms < due_ms {
            return Ok(false);
        }
        self.next_due_ms = Some(now_ms.saturating_add(self.period_ms));
        let slot = now_ms / self.period_ms;
        let ran = scheduler
            .trigger_no_catchup_with(&self.name, slot, lock, overlap)
            .await?;
        if ran && matches!(overlap, OverlapPolicy::SkipIfRunning) {
            scheduler.mark_running(&self.name);
        }
        Ok(ran)
    }
}

impl core::fmt::Debug for IntervalJob {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IntervalJob")
            .field("name", &self.name)
            .field("period_ms", &self.period_ms)
            .field("next_due_ms", &self.next_due_ms)
            .finish()
    }
}
