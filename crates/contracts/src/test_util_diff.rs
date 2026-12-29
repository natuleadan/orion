//! Differential property runner with integrated `ShortLex` minimization and
//! mutation-suite verification helpers (`#![no_std]` + `alloc`).

use alloc::format;
use alloc::string::String;
use core::fmt::Debug;

use super::test_util_shrink::{MinimizationReport, ProbeOutcome, SequenceMinimizer};
use super::test_util_tape::{ChoiceStream, FailureTag, SeedArtifact};

/// Configuration for [`run_differential`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffConfig {
    /// Base PRNG seed for trial generation.
    pub seed: u64,
    /// Number of trials to execute.
    pub trials: u64,
    /// Maximum minimization evaluations executed upon divergence.
    pub shrink_budget: u64,
    /// Suite label embedded into emitted `or1_` seed artifacts.
    pub suite: String,
}

impl Default for DiffConfig {
    fn default() -> Self {
        Self {
            seed: 1,
            trials: 128,
            shrink_budget: 256,
            suite: String::from("diff"),
        }
    }
}

/// Cause preventing a differential run from reaching a conclusive verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum InconclusiveCause {
    /// Every trial was discarded by generator preconditions.
    NoValidInputs,
    /// Trial count was configured to zero.
    EmptyRun,
}

/// Verdict produced by [`run_differential`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DiffVerdict {
    /// Fast implementation and reference oracle agreed on every accepted trial.
    Agreed {
        /// Number of accepted trials.
        accepted: u64,
        /// Number of discarded trials.
        discarded: u64,
    },
    /// Fast implementation and reference oracle diverged on a minimized input.
    Diverged {
        /// Zero-based trial index that first failed.
        trial: u64,
        /// Seed of the failing trial.
        seed: u64,
        /// Compact `or1_` artifact reproducing the minimal failing input.
        artifact: String,
        /// Debug representation of the minimal failing input.
        input: String,
        /// Debug representation of the fast implementation's output.
        fast: String,
        /// Debug representation of the reference oracle's output.
        oracle: String,
        /// Minimization counters.
        minimization: MinimizationReport,
    },
    /// Run did not exercise any valid differential pair.
    Inconclusive {
        /// Cause of the inconclusive result.
        cause: InconclusiveCause,
    },
}

/// Compares `fast` against `oracle` across seeded trials, minimizing any
/// counterexample via [`SequenceMinimizer`] and emitting an `or1_` [`SeedArtifact`].
#[must_use]
pub fn run_differential<I, O, G, F, R>(
    cfg: &DiffConfig,
    mut draw_input: G,
    mut fast: F,
    mut oracle: R,
) -> DiffVerdict
where
    I: Debug,
    O: PartialEq + Debug,
    G: FnMut(&mut ChoiceStream) -> Option<I>,
    F: FnMut(&I) -> O,
    R: FnMut(&I) -> O,
{
    if cfg.trials == 0 {
        return DiffVerdict::Inconclusive {
            cause: InconclusiveCause::EmptyRun,
        };
    }
    let mut accepted = 0_u64;
    let mut discarded = 0_u64;
    let tag = FailureTag::new(&cfg.suite, "differential", "output_mismatch");

    for trial in 0..cfg.trials {
        let trial_seed = cfg.seed.wrapping_add(trial.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let mut stream = ChoiceStream::from_seed(trial_seed);
        let Some(input) = draw_input(&mut stream) else {
            discarded = discarded.saturating_add(1);
            continue;
        };
        if stream.was_discarded() {
            discarded = discarded.saturating_add(1);
            continue;
        }
        accepted = accepted.saturating_add(1);
        let fast_out = fast(&input);
        let oracle_out = oracle(&input);
        if fast_out != oracle_out {
            let mut minimizer = SequenceMinimizer::new(
                stream.recorded().to_vec(),
                stream.segments().to_vec(),
                tag,
                cfg.shrink_budget,
            );
            while let Some(mut cand) = minimizer.next_probe() {
                let outcome = match draw_input(&mut cand) {
                    Some(cand_input) if !cand.was_discarded() => {
                        if fast(&cand_input) == oracle(&cand_input) {
                            ProbeOutcome::Succeeded
                        } else {
                            ProbeOutcome::Reproduced(tag)
                        }
                    }
                    _ => ProbeOutcome::Discarded,
                };
                minimizer.submit_probe(outcome);
            }
            let min_seq = minimizer.minimal_sequence().to_vec();
            let artifact = SeedArtifact::encode(&cfg.suite, trial_seed, &min_seq);
            let mut replay = ChoiceStream::from_candidate(min_seq);
            let min_input = draw_input(&mut replay);
            let (in_str, f_str, o_str) = match min_input {
                Some(mi) => {
                    let fo = fast(&mi);
                    let oo = oracle(&mi);
                    (format!("{mi:?}"), format!("{fo:?}"), format!("{oo:?}"))
                }
                None => (format!("{input:?}"), format!("{fast_out:?}"), format!("{oracle_out:?}")),
            };
            return DiffVerdict::Diverged {
                trial,
                seed: trial_seed,
                artifact,
                input: in_str,
                fast: f_str,
                oracle: o_str,
                minimization: minimizer.report(),
            };
        }
    }

    if accepted == 0 {
        DiffVerdict::Inconclusive {
            cause: InconclusiveCause::NoValidInputs,
        }
    } else {
        DiffVerdict::Agreed {
            accepted,
            discarded,
        }
    }
}

/// Outcome of evaluating one planted mutant against a differential check.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum MutantCheck {
    /// Planted defect triggered a divergence as expected.
    Detected {
        /// Mutant identifier.
        mutant: String,
        /// Defect fingerprint.
        tag: FailureTag,
    },
    /// Planted defect diverged but with a different fingerprint than requested.
    UnexpectedTag {
        /// Mutant identifier.
        mutant: String,
        /// Observed fingerprint.
        observed: FailureTag,
        /// Expected fingerprint.
        expected: FailureTag,
    },
    /// Planted defect went undetected.
    Escaped {
        /// Mutant identifier.
        mutant: String,
        /// Summary of the non-diverging verdict.
        detail: String,
    },
}

/// Evaluates whether a planted mutant diverged under [`run_differential`].
#[must_use]
pub fn evaluate_mutant(
    mutant: &str,
    expected_tag: Option<FailureTag>,
    verdict: &DiffVerdict,
) -> MutantCheck {
    match verdict {
        DiffVerdict::Diverged { .. } => {
            let observed = FailureTag::new(mutant, "differential", "output_mismatch");
            if let Some(expected) = expected_tag
                && expected != observed
            {
                return MutantCheck::UnexpectedTag {
                    mutant: String::from(mutant),
                    observed,
                    expected,
                };
            }
            MutantCheck::Detected {
                mutant: String::from(mutant),
                tag: observed,
            }
        }
        other => MutantCheck::Escaped {
            mutant: String::from(mutant),
            detail: format!("mutant escaped with verdict {other:?}"),
        },
    }
}

/// Ensures a non-empty mutation suite has zero escaped or mismatched mutants.
///
/// # Errors
///
/// Returns an explanatory error string when `checks` is empty or any entry is not [`MutantCheck::Detected`].
pub fn assert_mutation_suite(checks: &[MutantCheck]) -> Result<usize, String> {
    if checks.is_empty() {
        return Err(String::from("mutation suite must contain at least one entry"));
    }
    for item in checks {
        if !matches!(item, MutantCheck::Detected { .. }) {
            return Err(format!("mutation suite failed: {item:?}"));
        }
    }
    Ok(checks.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn differential_detects_minimizes_mutant_and_enforces_non_empty_suite() {
        let cfg = DiffConfig {
            seed: 7,
            trials: 64,
            shrink_budget: 128,
            suite: String::from("arith"),
        };
        let draw_input = |s: &mut ChoiceStream| Some(s.uint_in(0, 100));
        let clean = run_differential(&cfg, draw_input, |&x| x.saturating_mul(2), |&x| x.saturating_add(x));
        assert!(matches!(clean, DiffVerdict::Agreed { accepted: 64, discarded: 0 }));
        assert!(matches!(
            evaluate_mutant("no_mutant", None, &clean),
            MutantCheck::Escaped { .. }
        ));

        let broken = run_differential(
            &cfg,
            draw_input,
            |&x| if x >= 10 { x * 2 + 1 } else { x * 2 },
            |&x| x * 2,
        );
        let DiffVerdict::Diverged { ref artifact, .. } = broken else {
            panic!("expected divergence");
        };
        assert!(SeedArtifact::decode(artifact).is_ok());

        let detected = evaluate_mutant("off_by_one", None, &broken);
        assert_eq!(assert_mutation_suite(&[detected]), Ok(1));
        assert!(assert_mutation_suite(&[]).is_err());
    }
}
