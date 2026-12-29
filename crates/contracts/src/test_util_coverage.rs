//! Anti-vacuity property coverage tracker and 64-bit operation selectors
//! (`#![no_std]` + `alloc`, deterministic ordered maps, zero `bool` parameters).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use super::test_util_tape::ChoiceStream;

/// Obligation declared for a named property coverage checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BranchObligation {
    /// Must be reached at least once AND hold every time.
    MustAlwaysHold,
    /// Must hold every time it is reached (zero hits allowed).
    HoldWhenReached,
    /// Must hold at least once across the run (catches vacuous passes).
    MustHoldSometimes,
    /// Must be reached at least once across the run.
    MustBeReached,
    /// Must never be reached.
    MustNeverReach,
}

/// Typed pass/fail outcome for a single property assertion (avoids `bool` params).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CheckOutcome {
    /// Property predicate held.
    Held,
    /// Property predicate failed.
    Failed,
}

impl From<bool> for CheckOutcome {
    fn from(passed: bool) -> Self {
        if passed { Self::Held } else { Self::Failed }
    }
}

/// Violation reported by [`CoverageTracker`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CoverageViolation {
    /// An immediate invariant (`MustAlwaysHold`, `HoldWhenReached`, `MustNeverReach`) broke.
    Immediate {
        /// Checkpoint name.
        site: String,
        /// Obligation that broke.
        obligation: BranchObligation,
    },
    /// An end-of-run coverage obligation was not satisfied.
    EndOfRun {
        /// Checkpoint name.
        site: String,
        /// Obligation that was missed.
        obligation: BranchObligation,
    },
    /// Same checkpoint name was used under two incompatible obligations.
    KindMismatch {
        /// Checkpoint name.
        site: String,
        /// Originally registered obligation.
        existing: BranchObligation,
        /// Conflicting obligation.
        attempted: BranchObligation,
    },
}

impl fmt::Display for CoverageViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Immediate { site, obligation } => {
                write!(f, "immediate coverage violation at '{site}' ({obligation:?})")
            }
            Self::EndOfRun { site, obligation } => {
                write!(f, "end-of-run coverage obligation missed at '{site}' ({obligation:?})")
            }
            Self::KindMismatch { site, existing, attempted } => {
                write!(f, "coverage kind mismatch at '{site}': {existing:?} vs {attempted:?}")
            }
        }
    }
}

impl core::error::Error for CoverageViolation {}

#[derive(Debug, Clone)]
struct CoveragePoint {
    name: String,
    obligation: BranchObligation,
    held: u64,
    failed: u64,
}

/// Tracks property reachability, anti-vacuity obligations, and numeric watermarks.
#[derive(Debug, Clone, Default)]
pub struct CoverageTracker {
    points: Vec<CoveragePoint>,
    index: BTreeMap<String, usize>,
    maxima: BTreeMap<String, i64>,
    minima: BTreeMap<String, i64>,
    immediate: Vec<CoverageViolation>,
}

impl CoverageTracker {
    /// Creates an empty coverage tracker.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            points: Vec::new(),
            index: BTreeMap::new(),
            maxima: BTreeMap::new(),
            minima: BTreeMap::new(),
            immediate: Vec::new(),
        }
    }

    /// Pre-registers a checkpoint so zero-hit vacuous runs fail [`Self::verify_all`].
    pub fn declare(&mut self, name: &str, obligation: BranchObligation) {
        let _ = self.register_point(name, obligation);
    }

    /// Records a [`BranchObligation::MustAlwaysHold`] observation.
    pub fn assert_invariant(&mut self, name: &str, outcome: CheckOutcome) {
        self.record(name, BranchObligation::MustAlwaysHold, outcome);
    }

    /// Records a [`BranchObligation::HoldWhenReached`] observation.
    pub fn assert_conditional(&mut self, name: &str, outcome: CheckOutcome) {
        self.record(name, BranchObligation::HoldWhenReached, outcome);
    }

    /// Records a [`BranchObligation::MustHoldSometimes`] witness observation.
    pub fn observe_witness(&mut self, name: &str, outcome: CheckOutcome) {
        self.record(name, BranchObligation::MustHoldSometimes, outcome);
    }

    /// Records that a [`BranchObligation::MustBeReached`] checkpoint was hit.
    pub fn mark_hit(&mut self, name: &str) {
        self.record(name, BranchObligation::MustBeReached, CheckOutcome::Held);
    }

    /// Records that a [`BranchObligation::MustNeverReach`] checkpoint was hit.
    pub fn mark_forbidden(&mut self, name: &str) {
        self.record(name, BranchObligation::MustNeverReach, CheckOutcome::Failed);
    }

    /// Tracks the maximum observed value for `name`.
    pub fn maximize(&mut self, name: &str, value: i64) {
        self.maxima
            .entry(String::from(name))
            .and_modify(|cur| *cur = (*cur).max(value))
            .or_insert(value);
    }

    /// Tracks the minimum observed value for `name`.
    pub fn minimize(&mut self, name: &str, value: i64) {
        self.minima
            .entry(String::from(name))
            .and_modify(|cur| *cur = (*cur).min(value))
            .or_insert(value);
    }

    /// Returns the recorded maximum watermark for `name`, if any.
    #[must_use]
    pub fn max_of(&self, name: &str) -> Option<i64> {
        self.maxima.get(name).copied()
    }

    /// Returns the recorded minimum watermark for `name`, if any.
    #[must_use]
    pub fn min_of(&self, name: &str) -> Option<i64> {
        self.minima.get(name).copied()
    }

    /// Merges counters, watermarks, and violations from `other` into `self`.
    pub fn merge(&mut self, other: &Self) {
        for point in &other.points {
            if let Some(idx) = self.register_point(&point.name, point.obligation) {
                self.points[idx].held = self.points[idx].held.saturating_add(point.held);
                self.points[idx].failed = self.points[idx].failed.saturating_add(point.failed);
            }
        }
        for (k, &v) in &other.maxima {
            self.maximize(k, v);
        }
        for (k, &v) in &other.minima {
            self.minimize(k, v);
        }
        self.immediate.extend(other.immediate.iter().cloned());
    }

    /// Verifies all immediate and end-of-run coverage obligations.
    ///
    /// # Errors
    ///
    /// Returns every violated obligation found.
    pub fn verify_all(&self) -> Result<(), Vec<CoverageViolation>> {
        let mut violations = self.immediate.clone();
        for point in &self.points {
            match point.obligation {
                BranchObligation::MustAlwaysHold => {
                    if point.held == 0 && point.failed == 0 {
                        violations.push(CoverageViolation::EndOfRun {
                            site: point.name.clone(),
                            obligation: point.obligation,
                        });
                    }
                }
                BranchObligation::MustHoldSometimes | BranchObligation::MustBeReached => {
                    if point.held == 0 {
                        violations.push(CoverageViolation::EndOfRun {
                            site: point.name.clone(),
                            obligation: point.obligation,
                        });
                    }
                }
                BranchObligation::HoldWhenReached | BranchObligation::MustNeverReach => {}
            }
        }
        if violations.is_empty() {
            Ok(())
        } else {
            Err(violations)
        }
    }

    fn register_point(&mut self, name: &str, obligation: BranchObligation) -> Option<usize> {
        if let Some(&idx) = self.index.get(name) {
            let existing = self.points[idx].obligation;
            if existing != obligation {
                self.immediate.push(CoverageViolation::KindMismatch {
                    site: String::from(name),
                    existing,
                    attempted: obligation,
                });
                return None;
            }
            return Some(idx);
        }
        let idx = self.points.len();
        self.points.push(CoveragePoint {
            name: String::from(name),
            obligation,
            held: 0,
            failed: 0,
        });
        self.index.insert(String::from(name), idx);
        Some(idx)
    }

    fn record(&mut self, name: &str, obligation: BranchObligation, outcome: CheckOutcome) {
        let Some(idx) = self.register_point(name, obligation) else {
            return;
        };
        match outcome {
            CheckOutcome::Held => {
                self.points[idx].held = self.points[idx].held.saturating_add(1);
            }
            CheckOutcome::Failed => {
                self.points[idx].failed = self.points[idx].failed.saturating_add(1);
                if matches!(
                    obligation,
                    BranchObligation::MustAlwaysHold
                        | BranchObligation::HoldWhenReached
                        | BranchObligation::MustNeverReach
                ) {
                    self.immediate.push(CoverageViolation::Immediate {
                        site: String::from(name),
                        obligation,
                    });
                }
            }
        }
    }
}

/// Compact 64-bit operation subset selector for randomized workload diversity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OpSelector {
    mask: u64,
    slots: u8,
}

impl OpSelector {
    /// Activates every operation index in `0..slot_count` (capped at `64`).
    #[must_use]
    pub const fn enable_all(slot_count: u8) -> Self {
        let slots = if slot_count > 64 { 64 } else { slot_count };
        let mask = if slots == 64 {
            u64::MAX
        } else if slots == 0 {
            0
        } else {
            (1_u64 << slots) - 1
        };
        Self { mask, slots }
    }

    /// Builds a selector retaining only the low `slot_count` bits (capped at `64`).
    #[must_use]
    pub const fn from_bitmask(raw_mask: u64, slot_count: u8) -> Self {
        let slots = if slot_count > 64 { 64 } else { slot_count };
        let valid = Self::enable_all(slots).mask;
        Self {
            mask: raw_mask & valid,
            slots,
        }
    }

    /// Samples a non-empty random operation subset from `stream`.
    #[must_use]
    pub fn sample_subset(stream: &mut ChoiceStream, slot_count: u8) -> Self {
        let slots = slot_count.min(64);
        if slots == 0 {
            return Self { mask: 0, slots: 0 };
        }
        let mut mask = 0_u64;
        for idx in 0..slots {
            if stream.pick(2) == 1 {
                mask |= 1_u64 << idx;
            }
        }
        if mask == 0 {
            let forced = u8::try_from(stream.pick(u64::from(slots))).unwrap_or(0);
            mask |= 1_u64 << forced;
        }
        Self { mask, slots }
    }

    /// Returns `true` when operation index `idx` is active in this selector.
    #[must_use]
    pub const fn contains_op(self, idx: u8) -> bool {
        idx < self.slots && ((self.mask >> idx) & 1) != 0
    }

    /// Returns how many operations are currently active.
    #[must_use]
    pub const fn enabled_len(self) -> u32 {
        self.mask.count_ones()
    }

    /// Draws one active operation index at random using `stream`, or `None` when empty.
    #[must_use]
    pub fn choose_op(self, stream: &mut ChoiceStream) -> Option<u8> {
        let count = self.enabled_len();
        if count == 0 {
            return None;
        }
        let target = stream.pick(u64::from(count));
        let mut seen = 0_u64;
        for idx in 0..self.slots {
            if self.contains_op(idx) {
                if seen == target {
                    return Some(idx);
                }
                seen += 1;
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catches_vacuous_runs_immediate_failures_and_kind_mismatches() {
        let mut tracker = CoverageTracker::new();
        tracker.declare("never_hit_always", BranchObligation::MustAlwaysHold);
        tracker.observe_witness("never_held", CheckOutcome::Failed);
        tracker.mark_forbidden("bad_branch");
        tracker.assert_invariant("bad_branch", CheckOutcome::Held);
        let errs = tracker.verify_all().expect_err("must fail");
        assert!(errs.iter().any(|e| matches!(e, CoverageViolation::EndOfRun { site, .. } if site == "never_hit_always")));
        assert!(errs.iter().any(|e| matches!(e, CoverageViolation::EndOfRun { site, .. } if site == "never_held")));
        assert!(errs.iter().any(|e| matches!(e, CoverageViolation::Immediate { site, .. } if site == "bad_branch")));
        assert!(errs.iter().any(|e| matches!(e, CoverageViolation::KindMismatch { site, .. } if site == "bad_branch")));

        let mut clean = CoverageTracker::new();
        clean.assert_invariant("inv", CheckOutcome::from(true));
        clean.observe_witness("edge", CheckOutcome::Held);
        clean.mark_hit("path");
        clean.maximize("depth", 5);
        clean.minimize("depth", 2);
        assert_eq!(clean.verify_all(), Ok(()));
        assert_eq!(clean.max_of("depth"), Some(5));
        assert_eq!(clean.min_of("depth"), Some(2));
    }

    #[test]
    fn op_selector_picks_active_slots_and_handles_empty() {
        let mut stream = ChoiceStream::from_seed(9);
        assert_eq!(OpSelector::from_bitmask(0, 8).choose_op(&mut stream), None);
        let sel = OpSelector::sample_subset(&mut stream, 6);
        assert!(sel.enabled_len() >= 1);
        let picked = sel.choose_op(&mut stream).expect("non-empty");
        assert!(sel.contains_op(picked));
    }
}
