//! Publish mode for the cron scheduler.
//!
//! [`CronPublisher`] bundles one job's expression, typed producer,
//! and payload; [`CronPublisher::tick`] evaluates the existing
//! no-catch-up cron gate on a [`Scheduler`] and, only when a tick
//! is due, publishes once. Paused/shut-down schedulers publish
//! nothing, skipped slots are never caught up, and a failed
//! publish consumes the slot (single attempt — no scheduler-local
//! retry loop; any re-delivery is caller composition over the
//! workspace's bounded retry pattern, or the producer's optional
//! DLQ).

use orion_contracts::{Clock, DistributedLockPort, DomainError};

use crate::channels::CronExpr;
use crate::scheduler::{OverlapPolicy, Scheduler};
use crate::typed_bus::TypedProducer;

/// One cron job's publish configuration.
pub struct CronPublisher<T> {
    job_name: String,
    expr: CronExpr,
    producer: TypedProducer<T>,
    payload: T,
}

impl<T> CronPublisher<T> {
    /// Creates a publisher for `job_name` matching `expr`.
    #[must_use]
    pub fn new(
        job_name: impl Into<String>,
        expr: CronExpr,
        producer: TypedProducer<T>,
        payload: T,
    ) -> Self {
        Self { job_name: job_name.into(), expr, producer, payload }
    }

    /// Returns the job name.
    #[must_use]
    pub fn job_name(&self) -> &str {
        &self.job_name
    }

    /// Evaluates the cron gate on `scheduler` at the current clock
    /// and publishes this publisher's payload once when due.
    ///
    /// Returns `Ok(true)` when a payload was published this call.
    /// Paused, shut-down, overlapping, already-run-this-slot,
    /// lock-denied, and non-matching ticks publish nothing and
    /// return `Ok(false)`.
    ///
    /// Running-state obligation: a due tick under
    /// [`OverlapPolicy::SkipIfRunning`] marks the job running
    /// *before* publishing. The caller must call
    /// `scheduler.mark_finished(job_name)` when the published work
    /// finishes or is abandoned — including after a publish error
    /// and after cancelling this future mid-flight — or the job
    /// stays blocked in silence.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] from the clock, distributed locking,
    /// or the producer. Slot semantics per failure point:
    /// clock/acquire failures leave the slot intact (same-slot
    /// retry may publish); lock-release and publish failures burn
    /// the slot without publishing (no same-slot retry — no
    /// catch-up storm by construction).
    pub async fn tick(
        &self,
        scheduler: &mut Scheduler,
        clock: &dyn Clock,
        overlap: OverlapPolicy,
        lock: &dyn DistributedLockPort,
    ) -> Result<bool, DomainError> {
        let due = scheduler
            .schedule_cron(&self.job_name, &self.expr, clock, overlap, lock)
            .await?;
        if !due {
            return Ok(false);
        }
        self.producer.publish(&self.payload).await?;
        Ok(true)
    }
}

impl<T> std::fmt::Debug for CronPublisher<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CronPublisher").field("job_name", &self.job_name).finish_non_exhaustive()
    }
}
