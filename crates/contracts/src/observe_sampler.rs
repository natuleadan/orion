//! Deterministic trace samplers for `#![no_std]` tracing pipelines.
//!
//! Provides 56-bit ratio sampling (fail-closed on `NaN` or negative rates) and
//! W3C `ParentBased` 4-way delegation (`remote_sampled`, `remote_unsampled`,
//! `local_sampled`, `local_unsampled`) without heap allocation or `bool` params.

/// Decision returned by [`TraceSampler::decide`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SamplingDecision {
    /// Drop the span completely (not recorded, not exported).
    Drop,
    /// Record span data locally but do not mark the W3C `sampled` flag (`0x01`).
    RecordOnly,
    /// Record and mark the W3C `sampled` flag (`0x01`) for export.
    RecordAndSample,
}

impl SamplingDecision {
    /// Returns `true` when the span should carry the W3C `sampled` (`0x01`) flag.
    #[must_use]
    pub const fn is_sampled(self) -> bool {
        matches!(self, Self::RecordAndSample)
    }

    /// Returns `true` when span data should be recorded (`RecordOnly` or `RecordAndSample`).
    #[must_use]
    pub const fn is_recorded(self) -> bool {
        !matches!(self, Self::Drop)
    }
}

/// Origin of a parent span context for [`TraceSampler::ParentBased`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ParentOrigin {
    /// Parent span was created inside the same process.
    Local,
    /// Parent span arrived across a process/network boundary (`traceparent`).
    Remote,
}

/// Sampling state carried by an existing parent span.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ParentSampled {
    /// Parent carried W3C trace flag bit `0x01`.
    Sampled,
    /// Parent did not carry W3C trace flag bit `0x01`.
    Unsampled,
}

/// Parent span metadata inspected by [`TraceSampler::decide`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ParentContext {
    /// Whether the parent came from a remote caller or local span.
    pub origin: ParentOrigin,
    /// Whether the parent was sampled.
    pub sampled: ParentSampled,
}

/// 56-bit deterministic ratio threshold (`0..=2^56`), matching W3C/OTel
/// consistent probability sampling precision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RatioRule {
    threshold: u64,
}

/// Maximum threshold (`2^56`), corresponding to 100% sampling.
pub const RATIO_SCALE_56: u64 = 1_u64 << 56;
const RATIO_MASK_56: u64 = RATIO_SCALE_56 - 1;

impl RatioRule {
    /// Builds a 56-bit threshold from a floating-point ratio in `[0.0, 1.0]`.
    ///
    /// Fail-closed: `NaN`, `-inf`, and values `<= 0.0` map to `0` (drop all);
    /// values `>= 1.0` (including `+inf`) map to [`RATIO_SCALE_56`] (sample all).
    #[must_use]
    pub fn from_ratio(ratio: f64) -> Self {
        if ratio.is_nan() || ratio <= 0.0 {
            return Self { threshold: 0 };
        }
        if ratio >= 1.0 {
            return Self { threshold: RATIO_SCALE_56 };
        }
        // `ratio` is strictly inside (0.0, 1.0), so scaling by 2^56 fits in 56 bits.
        // Extract exact integer floor via IEEE 754 bit fields without `as` casts.
        let bits = ratio.to_bits();
        let exp_raw = u32::try_from((bits >> 52) & 0x7ff).unwrap_or(0);
        let mant = (bits & 0x000f_ffff_ffff_ffff) | (1_u64 << 52);
        let unbiased = i32::try_from(exp_raw).unwrap_or(0) - 1023;
        // Value = mant * 2^(unbiased - 52); multiplied by 2^56 => mant * 2^(unbiased + 4).
        let shift = unbiased + 4;
        let threshold = if shift >= 0 {
            u32::try_from(shift)
                .ok()
                .and_then(|s| mant.checked_shl(s))
                .unwrap_or(RATIO_SCALE_56)
                .min(RATIO_SCALE_56)
        } else {
            u32::try_from(-shift)
                .ok()
                .and_then(|s| mant.checked_shr(s))
                .unwrap_or(0)
        };
        Self { threshold }
    }

    /// Creates a rule directly from a raw threshold clamped to `0..=RATIO_SCALE_56`.
    #[must_use]
    pub const fn from_threshold(threshold: u64) -> Self {
        Self {
            threshold: if threshold > RATIO_SCALE_56 {
                RATIO_SCALE_56
            } else {
                threshold
            },
        }
    }

    /// Returns the raw 56-bit threshold.
    #[must_use]
    pub const fn threshold(self) -> u64 {
        self.threshold
    }

    /// Evaluates the 56-bit rule against the low 56 bits of `trace_id`.
    #[must_use]
    pub const fn decide(self, trace_id: &[u8; 16]) -> SamplingDecision {
        if self.threshold == 0 {
            return SamplingDecision::Drop;
        }
        if self.threshold >= RATIO_SCALE_56 {
            return SamplingDecision::RecordAndSample;
        }
        let low = u64::from_be_bytes([
            trace_id[8],
            trace_id[9],
            trace_id[10],
            trace_id[11],
            trace_id[12],
            trace_id[13],
            trace_id[14],
            trace_id[15],
        ]);
        if (low & RATIO_MASK_56) < self.threshold {
            SamplingDecision::RecordAndSample
        } else {
            SamplingDecision::Drop
        }
    }
}

/// Leaf sampler used inside [`TraceSampler::ParentBased`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LeafSampler {
    /// Sample every span.
    AlwaysOn,
    /// Drop every span.
    AlwaysOff,
    /// Sample deterministically using a 56-bit trace-id ratio rule.
    TraceIdRatio56(RatioRule),
}

impl LeafSampler {
    /// Evaluates this leaf sampler for `trace_id`.
    #[must_use]
    pub const fn decide(self, trace_id: &[u8; 16]) -> SamplingDecision {
        match self {
            Self::AlwaysOn => SamplingDecision::RecordAndSample,
            Self::AlwaysOff => SamplingDecision::Drop,
            Self::TraceIdRatio56(rule) => rule.decide(trace_id),
        }
    }
}

/// Composable `Copy` trace sampler supporting root and 4-way parent-based delegation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TraceSampler {
    /// Sample every span.
    AlwaysOn,
    /// Drop every span.
    AlwaysOff,
    /// Sample deterministically by 56-bit trace-id ratio.
    TraceIdRatio56(RatioRule),
    /// Delegate based on parent presence, origin, and sampling state.
    ParentBased {
        /// Sampler used when no parent span exists.
        root: LeafSampler,
        /// Sampler used when a remote parent was sampled.
        remote_sampled: LeafSampler,
        /// Sampler used when a remote parent was not sampled.
        remote_unsampled: LeafSampler,
        /// Sampler used when a local parent was sampled.
        local_sampled: LeafSampler,
        /// Sampler used when a local parent was not sampled.
        local_unsampled: LeafSampler,
    },
}

impl TraceSampler {
    /// Standard W3C/OTel `ParentBased(root)`: respects parent sampling decision,
    /// delegating root spans to `root`.
    #[must_use]
    pub const fn parent_based(root: LeafSampler) -> Self {
        Self::ParentBased {
            root,
            remote_sampled: LeafSampler::AlwaysOn,
            remote_unsampled: LeafSampler::AlwaysOff,
            local_sampled: LeafSampler::AlwaysOn,
            local_unsampled: LeafSampler::AlwaysOff,
        }
    }

    /// Evaluates the sampling decision for `trace_id` and optional `parent`.
    #[must_use]
    pub const fn decide(self, trace_id: &[u8; 16], parent: Option<ParentContext>) -> SamplingDecision {
        match self {
            Self::AlwaysOn => SamplingDecision::RecordAndSample,
            Self::AlwaysOff => SamplingDecision::Drop,
            Self::TraceIdRatio56(rule) => rule.decide(trace_id),
            Self::ParentBased {
                root,
                remote_sampled,
                remote_unsampled,
                local_sampled,
                local_unsampled,
            } => match parent {
                None => root.decide(trace_id),
                Some(ParentContext { origin: ParentOrigin::Remote, sampled: ParentSampled::Sampled }) => {
                    remote_sampled.decide(trace_id)
                }
                Some(ParentContext { origin: ParentOrigin::Remote, sampled: ParentSampled::Unsampled }) => {
                    remote_unsampled.decide(trace_id)
                }
                Some(ParentContext { origin: ParentOrigin::Local, sampled: ParentSampled::Sampled }) => {
                    local_sampled.decide(trace_id)
                }
                Some(ParentContext { origin: ParentOrigin::Local, sampled: ParentSampled::Unsampled }) => {
                    local_unsampled.decide(trace_id)
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ratio_rule_is_fail_closed_and_56bit_accurate() {
        let low = [0_u8; 16];
        let high = [0xff_u8; 16];
        assert_eq!(RatioRule::from_ratio(f64::NAN).threshold(), 0);
        assert_eq!(RatioRule::from_ratio(-0.5).threshold(), 0);
        assert_eq!(RatioRule::from_ratio(0.0).decide(&low), SamplingDecision::Drop);
        assert_eq!(RatioRule::from_ratio(1.0).decide(&high), SamplingDecision::RecordAndSample);
        assert_eq!(RatioRule::from_ratio(2.0).threshold(), RATIO_SCALE_56);

        let half = RatioRule::from_ratio(0.5);
        assert_eq!(half.threshold(), RATIO_SCALE_56 / 2);
        assert_eq!(half.decide(&low), SamplingDecision::RecordAndSample);
        assert_eq!(half.decide(&high), SamplingDecision::Drop);
    }

    #[test]
    fn parent_based_covers_all_five_branches() {
        let sampler = TraceSampler::ParentBased {
            root: LeafSampler::AlwaysOff,
            remote_sampled: LeafSampler::AlwaysOn,
            remote_unsampled: LeafSampler::AlwaysOff,
            local_sampled: LeafSampler::AlwaysOn,
            local_unsampled: LeafSampler::AlwaysOn,
        };
        let tid = [1_u8; 16];
        assert_eq!(sampler.decide(&tid, None), SamplingDecision::Drop);
        assert_eq!(
            sampler.decide(&tid, Some(ParentContext { origin: ParentOrigin::Remote, sampled: ParentSampled::Sampled })),
            SamplingDecision::RecordAndSample
        );
        assert_eq!(
            sampler.decide(&tid, Some(ParentContext { origin: ParentOrigin::Remote, sampled: ParentSampled::Unsampled })),
            SamplingDecision::Drop
        );
        assert_eq!(
            sampler.decide(&tid, Some(ParentContext { origin: ParentOrigin::Local, sampled: ParentSampled::Sampled })),
            SamplingDecision::RecordAndSample
        );
        assert_eq!(
            sampler.decide(&tid, Some(ParentContext { origin: ParentOrigin::Local, sampled: ParentSampled::Unsampled })),
            SamplingDecision::RecordAndSample
        );
    }
}
