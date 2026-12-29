//! Iterative multi-stage `ShortLex` sequence minimizer with defect-tag locking
//! (`#![no_std]` + `alloc`).

use alloc::vec::Vec;

use super::test_util_tape::{ChoiceStream, FailureTag, SegmentMark};

/// Result reported by the caller after evaluating a candidate sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProbeOutcome {
    /// Candidate reproduced a failure carrying `tag`.
    Reproduced(FailureTag),
    /// Candidate succeeded without triggering a defect.
    Succeeded,
    /// Candidate failed a generator precondition and was discarded.
    Discarded,
}

/// Summary counters for one minimization run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MinimizationReport {
    /// Total candidate sequences evaluated.
    pub evaluations: u64,
    /// Number of strictly smaller `ShortLex` sequences adopted.
    pub accepted_steps: u64,
    /// Candidates rejected because they triggered a different [`FailureTag`].
    pub mismatched_tags: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReductionStage {
    DropSegments,
    BisectSlices,
    ClearEntry,
    ScaleDown,
    OrderPairs,
    Finished,
}

/// Pull-driven `ShortLex` minimizer over a [`ChoiceStream`] decision sequence.
///
/// Locks onto `locked_tag` so shorter sequences that fail with an unrelated
/// defect are never adopted, while recording every secondary tag encountered.
#[derive(Debug, Clone)]
pub struct SequenceMinimizer {
    best: Vec<u64>,
    segments: Vec<SegmentMark>,
    locked_tag: FailureTag,
    budget: u64,
    report: MinimizationReport,
    other_tags: Vec<FailureTag>,
    stage: ReductionStage,
    position: usize,
    slice_width: usize,
    inflight: Option<Vec<u64>>,
}

impl SequenceMinimizer {
    /// Starts a minimizer for `initial` failing with `locked_tag`.
    #[must_use]
    pub fn new(
        initial: Vec<u64>,
        segments: Vec<SegmentMark>,
        locked_tag: FailureTag,
        budget: u64,
    ) -> Self {
        let initial_width = (initial.len() / 2).max(1);
        Self {
            best: initial,
            segments,
            locked_tag,
            budget,
            report: MinimizationReport::default(),
            other_tags: Vec::new(),
            stage: ReductionStage::DropSegments,
            position: 0,
            slice_width: initial_width,
            inflight: None,
        }
    }

    /// Yields the next candidate [`ChoiceStream`] to test, or `None` when exhausted.
    pub fn next_probe(&mut self) -> Option<ChoiceStream> {
        if self.report.evaluations >= self.budget || self.stage == ReductionStage::Finished {
            return None;
        }
        loop {
            let candidate = match self.stage {
                ReductionStage::DropSegments => self.try_drop_segment(),
                ReductionStage::BisectSlices => self.try_bisect_slice(),
                ReductionStage::ClearEntry => self.try_clear_entry(),
                ReductionStage::ScaleDown => self.try_scale_down(),
                ReductionStage::OrderPairs => self.try_order_pair(),
                ReductionStage::Finished => return None,
            };
            if let Some(cand) = candidate {
                if shortlex_lt(&cand, &self.best) {
                    self.inflight = Some(cand.clone());
                    return Some(ChoiceStream::from_candidate(cand));
                }
            } else {
                self.advance_stage();
                if self.stage == ReductionStage::Finished {
                    return None;
                }
            }
        }
    }

    /// Submits the outcome of the last probe emitted by [`Self::next_probe`].
    pub fn submit_probe(&mut self, outcome: ProbeOutcome) {
        self.report.evaluations = self.report.evaluations.saturating_add(1);
        let Some(candidate) = self.inflight.take() else {
            return;
        };
        match outcome {
            ProbeOutcome::Reproduced(tag) if tag == self.locked_tag => {
                if shortlex_lt(&candidate, &self.best) {
                    self.best = candidate;
                    self.report.accepted_steps = self.report.accepted_steps.saturating_add(1);
                    self.position = 0;
                    self.slice_width = (self.best.len() / 2).max(1);
                }
            }
            ProbeOutcome::Reproduced(other) => {
                self.report.mismatched_tags = self.report.mismatched_tags.saturating_add(1);
                if !self.other_tags.contains(&other) {
                    self.other_tags.push(other);
                }
            }
            ProbeOutcome::Succeeded | ProbeOutcome::Discarded => {}
        }
    }

    /// Returns the minimal decision sequence retained so far.
    #[must_use]
    pub fn minimal_sequence(&self) -> &[u64] {
        &self.best
    }

    /// Returns evaluation and reduction counters.
    #[must_use]
    pub const fn report(&self) -> MinimizationReport {
        self.report
    }

    /// Returns distinct unrelated failure tags observed during minimization.
    #[must_use]
    pub fn other_tags(&self) -> &[FailureTag] {
        &self.other_tags
    }

    fn advance_stage(&mut self) {
        self.position = 0;
        self.stage = match self.stage {
            ReductionStage::DropSegments => {
                self.slice_width = (self.best.len() / 2).max(1);
                ReductionStage::BisectSlices
            }
            ReductionStage::BisectSlices => ReductionStage::ClearEntry,
            ReductionStage::ClearEntry => ReductionStage::ScaleDown,
            ReductionStage::ScaleDown => ReductionStage::OrderPairs,
            ReductionStage::OrderPairs | ReductionStage::Finished => ReductionStage::Finished,
        };
    }

    fn try_drop_segment(&mut self) -> Option<Vec<u64>> {
        while self.position < self.segments.len() {
            let seg = self.segments[self.position];
            self.position += 1;
            if seg.limit_index <= self.best.len() && seg.first_index < seg.limit_index {
                let mut cand =
                    Vec::with_capacity(self.best.len() - (seg.limit_index - seg.first_index));
                cand.extend_from_slice(&self.best[..seg.first_index]);
                cand.extend_from_slice(&self.best[seg.limit_index..]);
                if seg.count_index < cand.len() {
                    cand[seg.count_index] = 0;
                }
                return Some(cand);
            }
        }
        None
    }

    fn try_bisect_slice(&mut self) -> Option<Vec<u64>> {
        while self.slice_width > 0 && !self.best.is_empty() {
            let start = self.position;
            if start < self.best.len() {
                let end = (start + self.slice_width).min(self.best.len());
                self.position = end;
                let mut cand = Vec::with_capacity(self.best.len() - (end - start));
                cand.extend_from_slice(&self.best[..start]);
                cand.extend_from_slice(&self.best[end..]);
                return Some(cand);
            }
            self.position = 0;
            self.slice_width /= 2;
        }
        None
    }

    fn try_clear_entry(&mut self) -> Option<Vec<u64>> {
        while self.position < self.best.len() {
            let idx = self.position;
            self.position += 1;
            if self.best[idx] > 0 {
                let mut cand = self.best.clone();
                cand[idx] = 0;
                return Some(cand);
            }
        }
        None
    }

    fn try_scale_down(&mut self) -> Option<Vec<u64>> {
        while self.position < self.best.len() {
            let idx = self.position;
            self.position += 1;
            if self.best[idx] > 1 {
                let mut cand = self.best.clone();
                cand[idx] /= 2;
                return Some(cand);
            }
        }
        None
    }

    fn try_order_pair(&mut self) -> Option<Vec<u64>> {
        while self.position + 1 < self.best.len() {
            let idx = self.position;
            self.position += 1;
            if self.best[idx] > self.best[idx + 1] {
                let mut cand = self.best.clone();
                cand.swap(idx, idx + 1);
                return Some(cand);
            }
        }
        None
    }
}

fn shortlex_lt(cand: &[u64], best: &[u64]) -> bool {
    cand.len() < best.len() || (cand.len() == best.len() && cand < best)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimizes_sequence_while_locking_onto_target_defect_tag() {
        let target = FailureTag::new("suite", "op", "primary_bug");
        let secondary = FailureTag::new("suite", "op", "other_bug");
        let initial = alloc::vec![9, 42, 7, 100, 3, 88];
        let mut minimizer = SequenceMinimizer::new(initial, alloc::vec![], target, 256);

        while let Some(mut stream) = minimizer.next_probe() {
            let a = stream.pick(200);
            let b = stream.pick(200);
            let outcome = if a == 0 && b == 0 {
                ProbeOutcome::Reproduced(secondary)
            } else if a >= 5 || b >= 5 {
                ProbeOutcome::Reproduced(target)
            } else {
                ProbeOutcome::Succeeded
            };
            minimizer.submit_probe(outcome);
        }

        assert!(minimizer.minimal_sequence().len() <= 2);
        assert!(minimizer.minimal_sequence().iter().any(|&v| v >= 5));
        assert!(minimizer.other_tags().contains(&secondary));
        assert!(minimizer.report().accepted_steps > 0);
    }
}
