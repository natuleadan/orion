//! Bounded `LatestValueChannel`, `TwoLaneQueue`, `SeqReconciler`, and `CronExpr`.

use std::collections::VecDeque;

use orion_contracts::Priority;

use crate::error::RuntimeError;

/// O(1) bounded single-slot channel retaining only the latest state.
#[derive(Debug, Clone, Default)]
pub struct LatestValueChannel<T> {
    latest: Option<T>,
}

impl<T> LatestValueChannel<T> {
 /// Creates an empty [`LatestValueChannel`].
    pub const fn new() -> Self {
        Self { latest: None }
    }

 /// Publishes `value`, overwriting any unread previous state.
    pub fn publish(&mut self, value: T) {
        self.latest = Some(value);
    }

 /// Takes the latest value if present.
    pub fn take(&mut self) -> Option<T> {
        self.latest.take()
    }
}

/// Overflow policy for the volatile `Normal`/`Bulk` lane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "closed two-state queue policy")]
pub enum QueuePolicy {
    /// Reject the new item when the lane is full.
    FailFast,
    /// Drop the oldest volatile item and enqueue the new one.
    DropOldest,
}

/// Bounded two-lane queue giving `Emergency`/`Control` preemption over `Normal`/`Bulk`.
#[derive(Debug, Clone)]
pub struct TwoLaneQueue<T> {
    capacity: usize,
    high: VecDeque<T>,
    normal: VecDeque<T>,
}

impl<T> TwoLaneQueue<T> {
 /// Creates a [`TwoLaneQueue`] with bounded per-lane capacity.
    pub const fn new(capacity: usize) -> Self {
        Self {
            capacity,
            high: VecDeque::new(),
            normal: VecDeque::new(),
        }
    }

 /// Enqueues `item` under `priority` with fail-fast overflow.
 ///
 /// Use [`Self::push_with_policy`] with [`QueuePolicy::DropOldest`] to compact
 /// the volatile lane under slow consumers.
 ///
 /// # Errors
 ///
 /// Returns [`RuntimeError::QueueFull`] if capacity is exhausted.
    pub fn push(&mut self, priority: Priority, item: T) -> Result<(), RuntimeError> {
        match priority {
            Priority::Emergency | Priority::Control => {
                if self.high.len() >= self.capacity {
                    return Err(RuntimeError::QueueFull);
                }
                self.high.push_back(item);
                Ok(())
            }
            Priority::Normal | Priority::Bulk => {
                if self.normal.len() >= self.capacity {
                    return Err(RuntimeError::QueueFull);
                }
                self.normal.push_back(item);
                Ok(())
            }
        }
    }

 /// Enqueues `item` with an explicit overflow policy for the volatile lane.
 ///
 /// The reliable `Control` lane always fails fast when full.
 ///
 /// # Errors
 ///
 /// Returns [`RuntimeError::QueueFull`] when a lane is full and the policy is
 /// [`QueuePolicy::FailFast`], or the reliable lane is exhausted.
    pub fn push_with_policy(
        &mut self,
        priority: Priority,
        item: T,
        policy: QueuePolicy,
    ) -> Result<(), RuntimeError> {
        if matches!(priority, Priority::Emergency | Priority::Control) {
            return self.push(priority, item);
        }
        if self.normal.len() >= self.capacity {
            if policy == QueuePolicy::FailFast {
                return Err(RuntimeError::QueueFull);
            }
            self.normal.pop_front();
        }
        self.normal.push_back(item);
        Ok(())
    }

 /// Pops the highest-priority available item.
    pub fn pop(&mut self) -> Option<T> {
        self.high.pop_front().or_else(|| self.normal.pop_front())
    }
}

/// Monotonic sequence reconciler dropping out-of-order stale frames.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SeqReconciler {
    highest_seq: Option<u64>,
}

impl SeqReconciler {
 /// Creates a fresh [`SeqReconciler`].
    pub const fn new() -> Self {
        Self { highest_seq: None }
    }

 /// Returns `true` if `seq` is strictly newer than all previously accepted sequences.
    pub fn accept(&mut self, seq: u64) -> bool {
        match self.highest_seq {
            Some(prev) if seq <= prev => false,
            _ => {
                self.highest_seq = Some(seq);
                true
            }
        }
    }
}

/// Validated 5-field cron expression (`min hour dom month dow`) rejecting impossible dates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronExpr {
    raw: String,
}

impl CronExpr {
 /// Parses and validates a 5-field cron expression, rejecting impossible calendar combos (e.g. Feb 30/31).
 ///
 /// # Errors
 ///
 /// Returns [`RuntimeError::InvalidCronExpr`] on invalid syntax, out-of-range fields, or impossible dates.
    pub fn parse(expr: &str) -> Result<Self, RuntimeError> {
        let fields: Vec<&str> = expr.split_whitespace().collect();
        if fields.len() != 5 {
            return Err(RuntimeError::InvalidCronExpr);
        }
        validate_cron_field(fields[0], 0, 59)?;
        validate_cron_field(fields[1], 0, 23)?;
        let dom = validate_cron_field(fields[2], 1, 31)?;
        let month = validate_cron_field(fields[3], 1, 12)?;
        validate_cron_field(fields[4], 0, 6)?;

        if let (Some(d), Some(m)) = (dom, month) {
            let max_days = match m {
                2 => 29,
                4 | 6 | 9 | 11 => 30,
                _ => 31,
            };
            if d > max_days {
                return Err(RuntimeError::InvalidCronExpr);
            }
        }
        Ok(Self {
            raw: String::from(expr.trim()),
        })
    }

 /// Returns the normalized expression string.
    pub fn as_str(&self) -> &str {
        &self.raw
    }
}

fn validate_cron_field(field: &str, min: u32, max: u32) -> Result<Option<u32>, RuntimeError> {
    if field == "*" {
        return Ok(None);
    }
    let mut single = None;
    let parts: Vec<&str> = field.split(',').collect();
    for part in &parts {
        if let Some(step) = part.strip_prefix("*/") {
            let s: u32 = step.parse().map_err(|_e| RuntimeError::InvalidCronExpr)?;
            if s == 0 || s > max {
                return Err(RuntimeError::InvalidCronExpr);
            }
        } else if let Some((start_s, end_s)) = part.split_once('-') {
            let start: u32 = start_s.parse().map_err(|_e| RuntimeError::InvalidCronExpr)?;
            let end: u32 = end_s.parse().map_err(|_e| RuntimeError::InvalidCronExpr)?;
            if start < min || end > max || start > end {
                return Err(RuntimeError::InvalidCronExpr);
            }
        } else {
            let val: u32 = part.parse().map_err(|_e| RuntimeError::InvalidCronExpr)?;
            if val < min || val > max {
                return Err(RuntimeError::InvalidCronExpr);
            }
            if parts.len() == 1 {
                single = Some(val);
            }
        }
    }
    Ok(single)
}

/// Fuzz-target entry helper for `fuzz_cron_expr`.
pub fn fuzz_parse_cron(data: &[u8]) {
    if let Ok(s) = core::str::from_utf8(data) {
        let _ = CronExpr::parse(s);
    }
}
