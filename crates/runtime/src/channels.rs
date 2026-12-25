//! Bounded `LatestValueChannel`, `TwoLaneQueue`, `SeqReconciler`, and `CronExpr`.

use std::collections::{BTreeSet, VecDeque};

use orion_contracts::Priority;

use crate::error::RuntimeError;

/// O(1) bounded single-slot channel retaining only the latest state.
#[derive(Debug, Clone, Default)]
pub struct LatestValueChannel<T> {
    latest: Option<T>,
    version: u64,
}

impl<T> LatestValueChannel<T> {
 /// Creates an empty [`LatestValueChannel`].
    pub const fn new() -> Self {
        Self {
            latest: None,
            version: 0,
        }
    }

 /// Publishes `value`, overwriting any unread previous state.
    pub fn publish(&mut self, value: T) {
        self.latest = Some(value);
        self.version = self.version.wrapping_add(1);
    }

    /// Returns the monotonic publication version (wrapping at `u64::MAX`).
    pub const fn version(&self) -> u64 {
        self.version
    }

    /// Borrows the latest value only when its version changed since `seen`.
    pub fn borrow_if_changed(&self, seen: u64) -> Option<&T> {
        if self.version == seen {
            None
        } else {
            self.latest.as_ref()
        }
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

/// Maximum reordering window retained by [`SeqReconciler`].
pub const MAX_WINDOW: u64 = 64;

/// Monotonic sequence reconciler with bounded out-of-order reordering.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SeqReconciler {
    highest_seq: Option<u64>,
    window: u64,
    max_window: u64,
    pending: BTreeSet<u64>,
}

impl SeqReconciler {
 /// Creates a fresh [`SeqReconciler`].
    pub const fn new() -> Self {
        Self {
            highest_seq: None,
            window: 0,
            max_window: MAX_WINDOW,
            pending: BTreeSet::new(),
        }
    }

    /// Creates a reconciler with a bounded reordering window (capped at [`MAX_WINDOW`]).
    #[must_use]
    pub fn with_window(window: u64) -> Self {
        Self {
            window: window.min(MAX_WINDOW),
            ..Self::new()
        }
    }

    /// Enables a bounded reordering window on an existing reconciler, preserving its state.
    #[must_use]
    pub fn with_reorder_window(mut self, window: u64) -> Self {
        self.window = window.min(self.effective_max_window());
        self
    }

    /// Raises (or lowers) the ceiling applied by [`Self::with_reorder_window`]
    /// (default [`MAX_WINDOW`]); `0` restores the default ceiling.
    #[must_use]
    pub fn with_max_window(mut self, max_window: u64) -> Self {
        self.max_window = max_window;
        self
    }

    const fn effective_max_window(&self) -> u64 {
        if self.max_window == 0 { MAX_WINDOW } else { self.max_window }
    }

 /// Returns `true` if `seq` is strictly newer than all previously accepted sequences.
    pub fn accept(&mut self, seq: u64) -> bool {
        if let Some(prev) = self.highest_seq
            && seq <= prev
        {
            return false;
        }
        if self.window == 0 {
            self.highest_seq = Some(seq);
            return true;
        }
        let base = self.highest_seq.unwrap_or(0);
        if seq.saturating_sub(base) > self.window || !self.pending.insert(seq) {
            return false;
        }
        let mut cursor = self.highest_seq.map_or(0, |value| value.saturating_add(1));
        let mut highest = self.highest_seq.unwrap_or(0);
        while self.pending.remove(&cursor) {
            highest = cursor;
            cursor = cursor.saturating_add(1);
        }
        self.highest_seq = Some(highest);
        true
    }

    /// Returns the number of buffered out-of-order sequences.
    pub fn pending_len(&self) -> usize {
        self.pending.len()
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
        let days = validate_cron_field(fields[2], 1, 31)?;
        let months = validate_cron_field(fields[3], 1, 12)?;
        validate_cron_field(fields[4], 0, 6)?;

        for day in &days {
            for month in &months {
                if *day > max_days(*month) {
                    return Err(RuntimeError::InvalidCronExpr);
                }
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

 /// Evaluates this expression against UTC date components.
 ///
 /// # Examples
 ///
 /// ```
 /// use orion_runtime::CronExpr;
 ///
 /// let expr = CronExpr::parse("*/15 6 * * 1").expect("valid");
 /// assert!(expr.matches_utc(30, 6, 10, 3, 1));
 /// ```
    pub fn matches_utc(
        &self,
        minute: u32,
        hour: u32,
        dom: u32,
        month: u32,
        dow: u32,
    ) -> bool {
        crate::cron::cron_matches_utc(&self.raw, minute, hour, dom, month, dow)
    }
}

fn max_days(month: u32) -> u32 {
    match month {
        2 => 29,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

fn validate_cron_field(field: &str, min: u32, max: u32) -> Result<Vec<u32>, RuntimeError> {
    if field == "*" {
        return Ok(Vec::new());
    }
    let mut values = Vec::new();
    for part in field.split(',') {
        if let Some(step) = part.strip_prefix("*/") {
            let stride: u32 = step.parse().map_err(|_e| RuntimeError::InvalidCronExpr)?;
            if stride == 0 || stride > max {
                return Err(RuntimeError::InvalidCronExpr);
            }
            let mut value = min;
            while value <= max {
                if value.is_multiple_of(stride) {
                    values.push(value);
                }
                value += 1;
            }
        } else if let Some((start_s, end_s)) = part.split_once('-') {
            let start: u32 = start_s.parse().map_err(|_e| RuntimeError::InvalidCronExpr)?;
            let end: u32 = end_s.parse().map_err(|_e| RuntimeError::InvalidCronExpr)?;
            if start < min || end > max || start > end {
                return Err(RuntimeError::InvalidCronExpr);
            }
            values.extend(start..=end);
        } else {
            let value: u32 = part.parse().map_err(|_e| RuntimeError::InvalidCronExpr)?;
            if value < min || value > max {
                return Err(RuntimeError::InvalidCronExpr);
            }
            values.push(value);
        }
    }
    values.sort_unstable();
    values.dedup();
    Ok(values)
}

/// Fuzz-target entry helper for `fuzz_cron_expr`.
pub fn fuzz_parse_cron(data: &[u8]) {
    let _ = crate::cron::replay_cron(data);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn borrow_if_changed_observes_publication_versions() {
        let mut channel = LatestValueChannel::new();
        assert_eq!(channel.version(), 0);
        assert_eq!(channel.borrow_if_changed(0), None);
        channel.publish(7_u32);
        assert_eq!(channel.version(), 1);
        assert_eq!(channel.borrow_if_changed(0), Some(&7));
        assert_eq!(channel.borrow_if_changed(1), None);
        channel.publish(9);
        assert_eq!(channel.borrow_if_changed(1), Some(&9));
        assert_eq!(channel.take(), Some(9));
    }

    #[test]
    fn seq_reconciler_reorders_within_a_bounded_window() {
        let mut legacy = SeqReconciler::new();
        assert!(legacy.accept(u64::MAX - 1));
        assert!(legacy.accept(u64::MAX));

        let mut ordered = SeqReconciler::with_window(4);
        assert!(ordered.accept(2));
        assert!(ordered.accept(1));
        assert_eq!(ordered.pending_len(), 0);
        assert!(ordered.accept(3));
        assert!(!ordered.accept(2));
        assert!(!ordered.accept(100));

        let mut capped = SeqReconciler::new();
        assert!(capped.accept(u64::MAX - 1));
        let mut capped = capped.with_reorder_window(64);
        assert!(capped.accept(u64::MAX));
        assert!(capped.pending.len() <= usize::try_from(MAX_WINDOW).unwrap_or(usize::MAX));
    }
}
