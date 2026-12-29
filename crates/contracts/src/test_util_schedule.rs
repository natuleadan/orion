//! Deterministic stateless interleaving explorer (exhaustive search and
//! conflict-pruned partial-order reduction) (`#![no_std]` + `alloc`).

use alloc::string::String;
use alloc::vec::Vec;

use super::test_util_tape::FailureTag;

/// Resource operation recorded for one scheduled worker step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ResourceOp {
    /// Non-mutating read of `target`.
    SharedLoad,
    /// Mutating write to `target`.
    ExclusiveStore,
    /// Atomic read-modify-write on `target`.
    AtomicUpdate,
    /// Worker suspended awaiting notification.
    Suspend,
    /// Worker notified another worker.
    Resume,
    /// Global ordering barrier across all workers.
    Barrier,
}

/// Single recorded event emitted by a worker during a schedule run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WorkerEvent {
    /// Worker index (`0..worker_cap`).
    pub worker: u16,
    /// Shared target identifier (`0` denotes worker-private state).
    pub target: u64,
    /// Operation performed on `target`.
    pub op: ResourceOp,
    /// Caller-assigned source site identifier.
    pub locus: u32,
}

impl WorkerEvent {
    /// Returns `true` when two events from distinct workers interfere on a shared
    /// target or involve a global [`ResourceOp::Barrier`].
    #[must_use]
    pub const fn interferes_with(&self, other: &Self) -> bool {
        if self.worker == other.worker {
            return false;
        }
        if matches!(self.op, ResourceOp::Barrier) || matches!(other.op, ResourceOp::Barrier) {
            return true;
        }
        self.target != 0
            && self.target == other.target
            && (!matches!(self.op, ResourceOp::SharedLoad)
                || !matches!(other.op, ResourceOp::SharedLoad))
    }
}

/// Resource limits enforced by [`search_exhaustive`] and [`search_conflict_pruned`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExplorerLimits {
    /// Maximum distinct workers allowed.
    pub worker_cap: u16,
    /// Maximum forced worker switches per interleaving.
    pub switch_cap: u32,
    /// Maximum total interleavings explored before returning [`ExplorationVerdict::Bounded`].
    pub run_cap: u64,
    /// Maximum steps per interleaving.
    pub trace_cap: usize,
}

impl Default for ExplorerLimits {
    fn default() -> Self {
        Self {
            worker_cap: 4,
            switch_cap: 2,
            run_cap: 2_048,
            trace_cap: 64,
        }
    }
}

/// Terminal outcome of one deterministic execution trace.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TraceOutcome {
    /// All workers finished and invariants held.
    Completed,
    /// An invariant or assertion failed.
    Violated {
        /// Stable defect fingerprint.
        tag: FailureTag,
        /// Diagnostic message.
        detail: String,
    },
    /// Execution stopped early at the configured step ceiling.
    Truncated,
}

/// Execution log returned by the caller's deterministic worker driver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionTrace {
    /// Worker selected at each scheduling step.
    pub order: Vec<u16>,
    /// Recorded event at each step (same length as `order`).
    pub log: Vec<WorkerEvent>,
    /// Runnable worker set at each step (same length as `order`).
    pub runnable_sets: Vec<Vec<u16>>,
    /// Terminal outcome of the trace.
    pub outcome: TraceOutcome,
}

/// Verdict produced by [`search_exhaustive`] or [`search_conflict_pruned`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExplorationVerdict {
    /// Every reachable interleaving within limits passed.
    Exhaustive {
        /// Total runs executed.
        runs: u64,
        /// Total steps executed across all runs.
        steps: u64,
    },
    /// Search terminated due to switch, run, or trace bounds.
    Bounded {
        /// Total runs executed.
        runs: u64,
        /// Total steps executed across all runs.
        steps: u64,
    },
    /// A failing interleaving was discovered.
    Counterexample {
        /// Defect fingerprint reported by the harness.
        tag: FailureTag,
        /// Diagnostic detail.
        detail: String,
        /// Worker selection prefix reproducing the failure.
        order: Vec<u16>,
        /// Forced switch count in `order`.
        switches: u32,
    },
}

/// Counts forced context switches where the previous worker remained runnable.
#[must_use]
pub fn forced_switches(order: &[u16], runnable_sets: &[Vec<u16>]) -> u32 {
    let mut count = 0_u32;
    for idx in 1..order.len() {
        let prev = order[idx - 1];
        let cur = order[idx];
        if cur != prev
            && runnable_sets
                .get(idx)
                .is_some_and(|en| en.contains(&prev))
        {
            count = count.saturating_add(1);
        }
    }
    count
}

/// Explores every reachable worker interleaving within `limits`.
pub fn search_exhaustive<F>(limits: ExplorerLimits, mut drive: F) -> ExplorationVerdict
where
    F: FnMut(&[u16]) -> ExecutionTrace,
{
    run_explorer(limits, &mut drive, SearchMode::Full)
}

/// Explores worker interleavings pruning independent permutations that share no
/// interfering resource accesses.
pub fn search_conflict_pruned<F>(limits: ExplorerLimits, mut drive: F) -> ExplorationVerdict
where
    F: FnMut(&[u16]) -> ExecutionTrace,
{
    run_explorer(limits, &mut drive, SearchMode::ConflictPruned)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SearchMode {
    Full,
    ConflictPruned,
}

fn run_explorer<F>(
    limits: ExplorerLimits,
    drive: &mut F,
    mode: SearchMode,
) -> ExplorationVerdict
where
    F: FnMut(&[u16]) -> ExecutionTrace,
{
    let mut frontier: Vec<Vec<u16>> = alloc::vec![Vec::new()];
    let mut seen: Vec<Vec<u16>> = Vec::new();
    let mut runs = 0_u64;
    let mut total_steps = 0_u64;
    let mut hit_bound = false;

    while let Some(prefix) = frontier.pop() {
        if runs >= limits.run_cap {
            hit_bound = true;
            break;
        }
        let trace = drive(&prefix);
        runs = runs.saturating_add(1);
        total_steps = total_steps.saturating_add(u64::try_from(trace.order.len()).unwrap_or(0));

        if let Some(breach) = validate_trace(&trace, limits.worker_cap) {
            return breach;
        }
        if trace.order.len() > limits.trace_cap {
            hit_bound = true;
        }
        let switches = forced_switches(&trace.order, &trace.runnable_sets);
        match trace.outcome {
            TraceOutcome::Violated { tag, detail } => {
                return ExplorationVerdict::Counterexample {
                    tag,
                    detail,
                    order: trace.order,
                    switches,
                };
            }
            TraceOutcome::Truncated => hit_bound = true,
            TraceOutcome::Completed => {}
        }

        let start_depth = prefix.len();
        let depth_end = trace.order.len().min(limits.trace_cap);
        for pos in start_depth..depth_end {
            let chosen = trace.order[pos];
            let alternatives = match mode {
                SearchMode::Full => trace.runnable_sets[pos].clone(),
                SearchMode::ConflictPruned => conflict_alternatives(&trace, pos, chosen),
            };
            for alt in alternatives {
                if alt == chosen {
                    continue;
                }
                let mut next_prefix = Vec::with_capacity(pos + 1);
                next_prefix.extend_from_slice(&trace.order[..pos]);
                next_prefix.push(alt);
                if forced_switches(&next_prefix, &trace.runnable_sets[..=pos]) > limits.switch_cap {
                    hit_bound = true;
                    continue;
                }
                if !seen.contains(&next_prefix) {
                    seen.push(next_prefix.clone());
                    frontier.push(next_prefix);
                }
            }
        }
    }

    if hit_bound {
        ExplorationVerdict::Bounded {
            runs,
            steps: total_steps,
        }
    } else {
        ExplorationVerdict::Exhaustive {
            runs,
            steps: total_steps,
        }
    }
}

fn conflict_alternatives(trace: &ExecutionTrace, pos: usize, chosen: u16) -> Vec<u16> {
    let mut out = Vec::new();
    let ev_pos = trace.log[pos];
    for later in (pos + 1)..trace.log.len() {
        let later_ev = trace.log[later];
        if ev_pos.interferes_with(&later_ev) && later_ev.worker != chosen {
            if trace.runnable_sets[pos].contains(&later_ev.worker) {
                if !out.contains(&later_ev.worker) {
                    out.push(later_ev.worker);
                }
            } else {
                for &en in &trace.runnable_sets[pos] {
                    if en != chosen && !out.contains(&en) {
                        out.push(en);
                    }
                }
            }
        }
    }
    out
}

fn validate_trace(trace: &ExecutionTrace, worker_cap: u16) -> Option<ExplorationVerdict> {
    if trace.order.len() != trace.log.len() || trace.order.len() != trace.runnable_sets.len() {
        return Some(ExplorationVerdict::Counterexample {
            tag: FailureTag::new("schedule", "contract", "length_mismatch"),
            detail: String::from("execution trace vector lengths diverged"),
            order: trace.order.clone(),
            switches: 0,
        });
    }
    for (idx, &worker) in trace.order.iter().enumerate() {
        if worker >= worker_cap || !trace.runnable_sets[idx].contains(&worker) {
            return Some(ExplorationVerdict::Counterexample {
                tag: FailureTag::new("schedule", "contract", "invalid_worker"),
                detail: String::from("trace selected non-runnable or out-of-range worker"),
                order: trace.order.clone(),
                switches: 0,
            });
        }
    }
    None
}

/// Shortens a failing worker prefix while preserving `target_tag`.
#[must_use]
pub fn trim_interleaving<F>(order: &[u16], target_tag: FailureTag, mut drive: F) -> Vec<u16>
where
    F: FnMut(&[u16]) -> ExecutionTrace,
{
    let mut best = order.to_vec();
    let mut len = best.len();
    while len > 1 {
        let candidate = &best[..len - 1];
        let trace = drive(candidate);
        if matches!(trace.outcome, TraceOutcome::Violated { tag, .. } if tag == target_tag) {
            best = candidate.to_vec();
            len = best.len();
        } else {
            break;
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drive_two_worker_race(prefix: &[u16], shared_target: u64) -> ExecutionTrace {
        let mut pc = [0_usize; 2];
        let mut local = [0_u64; 2];
        let mut shared = 0_u64;
        let mut order = Vec::new();
        let mut log = Vec::new();
        let mut runnable_sets = Vec::new();

        for step_idx in 0..8 {
            let mut runnable = Vec::new();
            for worker in 0_u16..2 {
                if pc[usize::from(worker)] < 2 {
                    runnable.push(worker);
                }
            }
            if runnable.is_empty() {
                break;
            }
            let worker = prefix
                .get(step_idx)
                .copied()
                .filter(|w| runnable.contains(w))
                .unwrap_or(runnable[0]);
            runnable_sets.push(runnable);
            order.push(worker);
            let idx = usize::from(worker);
            let target = if shared_target == 0 { u64::from(worker) + 1 } else { shared_target };
            if pc[idx] == 0 {
                local[idx] = shared;
                log.push(WorkerEvent { worker, target, op: ResourceOp::SharedLoad, locus: 1 });
            } else {
                shared = local[idx] + 1;
                log.push(WorkerEvent { worker, target, op: ResourceOp::ExclusiveStore, locus: 2 });
            }
            pc[idx] += 1;
        }
        let outcome = if shared_target != 0 && shared != 2 {
            TraceOutcome::Violated {
                tag: FailureTag::new("race", "counter", "lost_update"),
                detail: String::from("lost update"),
            }
        } else {
            TraceOutcome::Completed
        };
        ExecutionTrace { order, log, runnable_sets, outcome }
    }

    #[test]
    fn conflict_pruning_finds_races_prunes_independent_runs_and_handles_sticky_schedulers() {
        let limits = ExplorerLimits { worker_cap: 2, switch_cap: 4, run_cap: 256, trace_cap: 16 };
        assert!(matches!(
            search_exhaustive(limits, |p| drive_two_worker_race(p, 1)),
            ExplorationVerdict::Counterexample { .. }
        ));
        assert!(matches!(
            search_conflict_pruned(limits, |p| drive_two_worker_race(p, 1)),
            ExplorationVerdict::Counterexample { .. }
        ));

        let ExplorationVerdict::Exhaustive { runs: full_runs, .. } =
            search_exhaustive(limits, |p| drive_two_worker_race(p, 0))
        else {
            panic!("expected exhaustive full");
        };
        let ExplorationVerdict::Exhaustive { runs: pruned_runs, .. } =
            search_conflict_pruned(limits, |p| drive_two_worker_race(p, 0))
        else {
            panic!("expected exhaustive pruned");
        };
        assert_eq!(pruned_runs, 1);
        assert!(pruned_runs < full_runs);

        let drive_sticky = |prefix: &[u16]| {
            let mut pc = [0_usize; 2];
            let mut last: Option<u16> = None;
            let mut order = Vec::new();
            let mut log = Vec::new();
            let mut runnable_sets = Vec::new();
            for step_idx in 0..4 {
                let mut runnable = Vec::new();
                for w in 0_u16..2 {
                    if pc[usize::from(w)] < 2 {
                        runnable.push(w);
                    }
                }
                if runnable.is_empty() {
                    break;
                }
                let worker = prefix
                    .get(step_idx)
                    .copied()
                    .filter(|w| runnable.contains(w))
                    .or_else(|| last.filter(|w| runnable.contains(w)))
                    .unwrap_or(runnable[0]);
                last = Some(worker);
                runnable_sets.push(runnable);
                order.push(worker);
                log.push(WorkerEvent { worker, target: 1, op: ResourceOp::ExclusiveStore, locus: 1 });
                pc[usize::from(worker)] += 1;
            }
            let outcome = if order.starts_with(&[1, 0]) {
                TraceOutcome::Violated {
                    tag: FailureTag::new("sticky", "order", "one_then_zero"),
                    detail: String::from("asymmetric [1, 0] bug"),
                }
            } else {
                TraceOutcome::Completed
            };
            ExecutionTrace { order, log, runnable_sets, outcome }
        };
        assert!(matches!(search_exhaustive(limits, drive_sticky), ExplorationVerdict::Counterexample { .. }));
        assert!(matches!(search_conflict_pruned(limits, drive_sticky), ExplorationVerdict::Counterexample { .. }));
    }
}
