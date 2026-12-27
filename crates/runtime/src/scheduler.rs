//! UTC cron evaluator and distributed no-catch-up `Scheduler`.

use std::collections::{BTreeMap, BTreeSet};

use orion_contracts::{Clock, DistributedLockPort, DomainError};

use crate::channels::CronExpr;
use crate::cron::utc_components;
use crate::error::RuntimeError;

/// Overlap policy when a scheduled job is still executing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum OverlapPolicy {
 /// Skip the tick if the previous execution is still in flight.
    #[default]
    SkipIfRunning,
 /// Allow concurrent ticks.
    AllowConcurrent,
}

/// Distributed cron/interval scheduler without catch-up storms on pause/resume.
#[derive(Debug, Default)]
pub struct Scheduler {
    last_run_slot: BTreeMap<String, u64>,
    running_jobs: BTreeSet<String>,
    active_locks: BTreeMap<String, u64>,
    paused: bool,
    shut_down: bool,
    aborted: bool,
}

impl Scheduler {
 /// Creates a new [`Scheduler`].
    pub fn new() -> Self {
        Self::default()
    }

 /// Pauses scheduling; elapsed ticks while paused are skipped without catch-up.
    pub const fn pause(&mut self) {
        self.paused = true;
    }

 /// Resumes scheduling if not shut down; returns [`RuntimeError::ShutdownTriggered`] after shutdown.
 ///
 /// # Errors
 ///
 /// Returns [`RuntimeError::ShutdownTriggered`] if [`Self::shutdown`] has already been called.
    pub const fn resume(&mut self) -> Result<(), RuntimeError> {
        if self.aborted {
            return Err(RuntimeError::Aborted);
        }
        if self.shut_down {
            return Err(RuntimeError::ShutdownTriggered);
        }
        self.paused = false;
        Ok(())
    }

 /// Permanently aborts scheduling; no tick or resume is admitted afterwards.
    pub const fn abort(&mut self) {
        self.aborted = true;
        self.paused = true;
    }

 /// Returns whether the scheduler was explicitly aborted.
    pub const fn is_aborted(&self) -> bool {
        self.aborted
    }

 /// Permanently shuts down the scheduler, rejecting any future [`Self::resume`] or ticks.
    pub const fn shutdown(&mut self) {
        self.shut_down = true;
        self.paused = true;
    }

 /// Marks `job_name` as running so [`OverlapPolicy::SkipIfRunning`] skips
 /// its ticks until [`Self::mark_finished`] is called.
    pub fn mark_running(&mut self, job_name: &str) {
        self.running_jobs.insert(String::from(job_name));
    }

 /// Marks `job_name` as finished so [`OverlapPolicy::SkipIfRunning`] can admit future ticks.
    pub fn mark_finished(&mut self, job_name: &str) {
        self.running_jobs.remove(job_name);
        self.active_locks.remove(job_name);
    }

 /// Marks `job_name` as finished and releases its held distributed lock token, if any.
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] if releasing the distributed lock fails.
    pub async fn mark_finished_with_lock(
        &mut self,
        job_name: &str,
        lock: &dyn DistributedLockPort,
    ) -> Result<(), DomainError> {
        self.running_jobs.remove(job_name);
        if let Some(token) = self.active_locks.remove(job_name) {
            lock.release(job_name, token).await?;
        }
        Ok(())
    }

 /// Triggers `job_name` for `current_slot` without catching up skipped slots, using `lock`.
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] if `lock.try_acquire` or `lock.release` fails.
    pub async fn trigger_no_catchup(
        &mut self,
        job_name: &str,
        current_slot: u64,
        lock: &dyn DistributedLockPort,
    ) -> Result<bool, DomainError> {
        self.trigger_no_catchup_with(job_name, current_slot, lock, OverlapPolicy::SkipIfRunning)
            .await
    }

    pub(crate) async fn trigger_no_catchup_with(
        &mut self,
        job_name: &str,
        current_slot: u64,
        lock: &dyn DistributedLockPort,
        overlap: OverlapPolicy,
    ) -> Result<bool, DomainError> {
        if self.aborted || self.shut_down || self.paused {
            return Ok(false);
        }
        if matches!(overlap, OverlapPolicy::SkipIfRunning) && self.running_jobs.contains(job_name) {
            return Ok(false);
        }
        if self.last_run_slot.get(job_name) == Some(&current_slot) {
            return Ok(false);
        }
        let Some(token) = lock.try_acquire(job_name, 5_000).await? else {
            return Ok(false);
        };
        self.last_run_slot.insert(String::from(job_name), current_slot);
        if matches!(overlap, OverlapPolicy::SkipIfRunning) {
            self.active_locks.insert(String::from(job_name), token);
        } else {
            lock.release(job_name, token).await?;
        }
        Ok(true)
    }

 /// Evaluates a cron job at the current [`Clock`] timestamp with [`OverlapPolicy`].
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] if distributed locking fails.
    pub async fn tick_with_clock(
        &mut self,
        job_name: &str,
        clock: &dyn Clock,
        overlap: OverlapPolicy,
        lock: &dyn DistributedLockPort,
    ) -> Result<bool, DomainError> {
        if self.shut_down || self.paused {
            return Ok(false);
        }
        if matches!(overlap, OverlapPolicy::SkipIfRunning) && self.running_jobs.contains(job_name) {
            return Ok(false);
        }
        let millis = u64::try_from(clock.now().to_unix_millis()?.max(0)).unwrap_or(0);
        let minute_slot = millis / 60_000;
        let ran = self
            .trigger_no_catchup_with(job_name, minute_slot, lock, overlap)
            .await?;
        if ran && matches!(overlap, OverlapPolicy::SkipIfRunning) {
            self.running_jobs.insert(String::from(job_name));
        }
        Ok(ran)
    }

 /// Triggers `job_name` when `expr` matches the current UTC minute.
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] if distributed locking fails.
 ///
 /// # Examples
 ///
 /// ```
 /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
 /// use std::task::{Context, Poll, Waker};
 /// use orion_contracts::{BoxFuture, DistributedLockPort, DomainError};
 /// use orion_contracts::test_util::SyntheticClock;
 /// use orion_runtime::{CronExpr, OverlapPolicy, Scheduler};
 ///
 /// struct NoLock;
 /// impl DistributedLockPort for NoLock {
 ///     fn try_acquire<'a>(&'a self, _name: &'a str, _ttl: u64)
 ///         -> BoxFuture<'a, Result<Option<u64>, DomainError>> {
 ///         Box::pin(async { Ok(None) })
 ///     }
 ///     fn release<'a>(&'a self, _name: &'a str, _token: u64)
 ///         -> BoxFuture<'a, Result<(), DomainError>> {
 ///         Box::pin(async { Ok(()) })
 ///     }
 /// }
 ///
 /// let mut scheduler = Scheduler::new();
 /// let expr = CronExpr::parse("* * * * *")?;
 /// let clock = SyntheticClock::new(120_000);
 /// let mut future = Box::pin(scheduler.schedule_cron(
 ///     "job", &expr, &clock, OverlapPolicy::SkipIfRunning, &NoLock,
 /// ));
 /// let waker = Waker::noop();
 /// let mut context = Context::from_waker(waker);
 /// assert!(matches!(future.as_mut().poll(&mut context), Poll::Ready(Ok(false))));
 /// # Ok(())
 /// # }
 /// ```
    pub async fn schedule_cron(
        &mut self,
        job_name: &str,
        expr: &CronExpr,
        clock: &dyn Clock,
        overlap: OverlapPolicy,
        lock: &dyn DistributedLockPort,
    ) -> Result<bool, DomainError> {
        if self.shut_down || self.paused {
            return Ok(false);
        }
        let millis = u64::try_from(clock.now_millis().max(0)).unwrap_or(0);
        let (minute, hour, dom, month, dow) = utc_components(millis);
        if !expr.matches_utc(minute, hour, dom, month, dow) {
            return Ok(false);
        }
        self.tick_with_clock(job_name, clock, overlap, lock).await
    }
}

pub use crate::cron::cron_matches_utc;

/// Blocking thread timer implementing `AsyncTimerPort` on `std`.
///
/// Sleeps on the calling thread; correct for low-frequency scheduler ticks,
/// not for high-frequency `TickMs` loops (which use `SyntheticClock` in tests).
#[derive(Debug, Clone, Copy)]
pub struct StdThreadTimer;

impl orion_contracts::AsyncTimerPort for StdThreadTimer {
    fn sleep_ms(&self, duration_ms: u64) -> orion_contracts::BoxFuture<'_, ()> {
        Box::pin(async move {
            std::thread::sleep(std::time::Duration::from_millis(duration_ms));
        })
    }
}



#[cfg(test)]
mod tests {
    use super::{OverlapPolicy, Scheduler};
    use crate::error::RuntimeError;
    use orion_contracts::{BoxFuture, DomainError, DistributedLockPort};

    struct Allow;
    impl DistributedLockPort for Allow {
        fn try_acquire(&self, _key: &str, _ttl_ms: u64) -> BoxFuture<'_, Result<Option<u64>, DomainError>> {
            Box::pin(async { Ok(Some(1)) })
        }
        fn release(&self, _key: &str, _token: u64) -> BoxFuture<'_, Result<(), DomainError>> {
            Box::pin(async { Ok(()) })
        }
    }

    #[test]
    fn abort_is_terminal_and_distinct_from_shutdown() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime");
        runtime.block_on(async {
            let mut scheduler = Scheduler::new();
            scheduler.abort();
            assert!(scheduler.is_aborted());
            assert_eq!(scheduler.resume(), Err(RuntimeError::Aborted));
            let fired = scheduler.trigger_no_catchup_with("job", 10, &Allow, OverlapPolicy::AllowConcurrent).await.expect("trigger");
            assert!(!fired, "aborted scheduler admits no ticks");
            scheduler.shutdown();
            assert!(scheduler.is_aborted(), "shutdown preserves aborted state");
            assert_eq!(scheduler.resume(), Err(RuntimeError::Aborted));
        });
    }
}
