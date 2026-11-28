//! UTC cron evaluator and distributed no-catch-up `Scheduler`.

use std::collections::{BTreeMap, BTreeSet};

use orion_contracts::{Clock, DistributedLockPort, DomainError};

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
    paused: bool,
    shut_down: bool,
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
        if self.shut_down {
            return Err(RuntimeError::ShutdownTriggered);
        }
        self.paused = false;
        Ok(())
    }

    /// Permanently shuts down the scheduler, rejecting any future [`Self::resume`] or ticks.
    pub const fn shutdown(&mut self) {
        self.shut_down = true;
        self.paused = true;
    }

    /// Marks `job_name` as finished so [`OverlapPolicy::SkipIfRunning`] can admit future ticks.
    pub fn mark_finished(&mut self, job_name: &str) {
        self.running_jobs.remove(job_name);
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
        if self.shut_down || self.paused {
            return Ok(false);
        }
        if self.running_jobs.contains(job_name) {
            return Ok(false);
        }
        if self.last_run_slot.get(job_name) == Some(&current_slot) {
            return Ok(false);
        }
        let Some(token) = lock.try_acquire(job_name, 5_000).await? else {
            return Ok(false);
        };
        self.last_run_slot.insert(String::from(job_name), current_slot);
        lock.release(job_name, token).await?;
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
        let ran = self.trigger_no_catchup(job_name, minute_slot, lock).await?;
        if ran && matches!(overlap, OverlapPolicy::SkipIfRunning) {
            self.running_jobs.insert(String::from(job_name));
        }
        Ok(ran)
    }
}

/// Evaluates whether a UTC minute/hour/day/month/dow matches a parsed 5-field cron expression.
///
/// Supports `*`, `*/step`, single integers, ranges (`1-5`), and comma-separated lists (`1,15`).
pub fn cron_matches_utc(expr: &str, minute: u32, hour: u32, dom: u32, month: u32, dow: u32) -> bool {
    let fields: Vec<&str> = expr.split_whitespace().collect();
    if fields.len() != 5 {
        return false;
    }
    field_matches(fields[0], minute)
        && field_matches(fields[1], hour)
        && field_matches(fields[2], dom)
        && field_matches(fields[3], month)
        && field_matches(fields[4], dow)
}

fn field_matches(field: &str, value: u32) -> bool {
    if field == "*" {
        return true;
    }
    for part in field.split(',') {
        if let Some(step_str) = part.strip_prefix("*/")
            && let Ok(step) = step_str.parse::<u32>()
            && step > 0
            && value % step == 0
        {
            return true;
        }
        if let Some((start_s, end_s)) = part.split_once('-')
            && let (Ok(start), Ok(end)) = (start_s.parse::<u32>(), end_s.parse::<u32>())
            && value >= start
            && value <= end
        {
            return true;
        }
        if let Ok(exact) = part.parse::<u32>()
            && value == exact
        {
            return true;
        }
    }
    false
}
