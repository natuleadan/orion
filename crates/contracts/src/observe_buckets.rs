//! Startup validation of duration buckets for sharded RED metrics.
//!
//! Bucket upper bounds are stored in a fixed-size array so validation needs
//! neither heap allocation nor a dependency. An invalid configuration is
//! rejected before any observation can be recorded.

use crate::error::{DomainError, ErrorKind};

use super::ShardedRedMetrics;

/// Cardinality cap on the number of duration buckets retained per instance.
pub const MAX_DURATION_BUCKETS: usize = 12;

/// Validated, strictly increasing duration bucket upper bounds in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DurationBuckets {
    uppers: [u64; MAX_DURATION_BUCKETS],
    len: usize,
}

impl DurationBuckets {
    /// Validates bucket upper bounds at startup.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when `uppers` is empty, exceeds
    /// [`MAX_DURATION_BUCKETS`], contains a zero bound, or is not strictly
    /// increasing.
    pub fn new(uppers: &[u64]) -> Result<Self, DomainError> {
        if uppers.is_empty() {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "buckets_empty",
                "no duration buckets",
            ));
        }
        if uppers.len() > MAX_DURATION_BUCKETS {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "buckets_cardinality",
                "too many duration buckets",
            ));
        }
        let mut stored = [0_u64; MAX_DURATION_BUCKETS];
        let mut previous = 0_u64;
        for (index, &upper) in uppers.iter().enumerate() {
            if upper == 0 {
                return Err(DomainError::new(
                    ErrorKind::InvalidInput,
                    "buckets_invalid",
                    "zero bucket upper bound",
                ));
            }
            if upper <= previous {
                return Err(DomainError::new(
                    ErrorKind::InvalidInput,
                    "buckets_unordered",
                    "bucket bounds must strictly increase",
                ));
            }
            stored[index] = upper;
            previous = upper;
        }
        Ok(Self {
            uppers: stored,
            len: uppers.len(),
        })
    }

    /// Returns the standard Prometheus-style bounds in milliseconds.
    #[must_use]
    pub const fn standard() -> Self {
        Self { uppers: [5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 30000], len: MAX_DURATION_BUCKETS }
    }

    /// Returns a single unbounded bucket used by the default constructor.
    #[must_use]
    pub const fn unbounded() -> Self {
        Self {
            uppers: [u64::MAX; MAX_DURATION_BUCKETS],
            len: 1,
        }
    }

    /// Constructs `count` linearly spaced bounds: `start_ms + i * width_ms`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if `count == 0`, `count > MAX_DURATION_BUCKETS`,
    /// `start_ms == 0`, `width_ms == 0`, or arithmetic overflows `u64`.
    pub fn linear(start_ms: u64, width_ms: u64, count: usize) -> Result<Self, DomainError> {
        if count == 0 || count > MAX_DURATION_BUCKETS || start_ms == 0 || width_ms == 0 {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "buckets_invalid",
                "invalid linear duration bucket parameters",
            ));
        }
        let mut raw = [0_u64; MAX_DURATION_BUCKETS];
        let mut current = start_ms;
        for (idx, slot) in raw.iter_mut().take(count).enumerate() {
            if idx > 0 {
                current = current.checked_add(width_ms).ok_or_else(|| {
                    DomainError::new(ErrorKind::InvalidInput, "buckets_invalid", "bucket bound overflow")
                })?;
            }
            *slot = current;
        }
        Self::new(&raw[..count])
    }

    /// Constructs `count` exponentially spaced bounds multiplied by `factor_num / factor_den`.
    ///
    /// Uses pure integer rational scaling so `#![no_std]` targets require no libm.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if `count == 0`, `count > MAX_DURATION_BUCKETS`,
    /// `start_ms == 0`, `factor_den == 0`, `factor_num <= factor_den`, or bounds fail to increase.
    pub fn exponential(
        start_ms: u64,
        factor_num: u64,
        factor_den: u64,
        count: usize,
    ) -> Result<Self, DomainError> {
        if count == 0
            || count > MAX_DURATION_BUCKETS
            || start_ms == 0
            || factor_den == 0
            || factor_num <= factor_den
        {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "buckets_invalid",
                "invalid exponential duration bucket parameters",
            ));
        }
        let mut raw = [0_u64; MAX_DURATION_BUCKETS];
        let mut current = start_ms;
        for (idx, slot) in raw.iter_mut().take(count).enumerate() {
            if idx > 0 {
                let scaled = u128::from(current)
                    .checked_mul(u128::from(factor_num))
                    .map(|p| p / u128::from(factor_den))
                    .and_then(|q| u64::try_from(q).ok())
                    .ok_or_else(|| {
                        DomainError::new(ErrorKind::InvalidInput, "buckets_invalid", "bucket bound overflow")
                    })?;
                if scaled <= current {
                    return Err(DomainError::new(
                        ErrorKind::InvalidInput,
                        "buckets_unordered",
                        "exponential factor must strictly increase bounds",
                    ));
                }
                current = scaled;
            }
            *slot = current;
        }
        Self::new(&raw[..count])
    }

    /// Returns the number of validated buckets.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns whether no buckets are configured.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the validated upper bounds in configured order.
    #[must_use]
    pub fn as_slice(&self) -> &[u64] {
        &self.uppers[..self.len]
    }

    /// Returns the first bucket index whose bound covers `duration_ms`.
    #[must_use]
    pub fn bucket_for(&self, duration_ms: u64) -> Option<usize> {
        self.as_slice()
            .iter()
            .position(|&upper| duration_ms <= upper)
    }

    /// Returns the first bucket index whose millisecond bound covers `duration_us`.
    #[must_use]
    pub fn bucket_for_us(&self, duration_us: u64) -> Option<usize> {
        self.as_slice()
            .iter()
            .position(|&upper| duration_us <= upper.saturating_mul(1_000))
    }
}

impl Default for DurationBuckets {
    fn default() -> Self {
        Self::unbounded()
    }
}

impl ShardedRedMetrics {
    /// Creates sharded counters with validated duration buckets.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the buckets are empty, exceed the
    /// cardinality cap, or are not strictly increasing.
    pub fn from_buckets(buckets: &[u64]) -> Result<Self, DomainError> {
        let buckets = DurationBuckets::new(buckets)?;
        let mut metrics = Self::new();
        metrics.buckets = buckets;
        Ok(metrics)
    }
}

#[cfg(test)]
mod tests {
    use crate::metrics::StatusClass;

    use super::*;

    #[test]
    fn buckets_reject_empty_unordered_and_oversized() {
        assert_eq!(
            DurationBuckets::new(&[])
                .expect_err("empty must fail")
                .code(),
            "buckets_empty",
            "empty rejection"
        );
        assert_eq!(
            DurationBuckets::new(&[10, 5])
                .expect_err("descending must fail")
                .code(),
            "buckets_unordered",
            "order rejection"
        );
        assert_eq!(
            DurationBuckets::new(&[5, 5])
                .expect_err("duplicate must fail")
                .code(),
            "buckets_unordered",
            "duplicate rejection"
        );
        assert_eq!(
            DurationBuckets::new(&[0, 5])
                .expect_err("zero must fail")
                .code(),
            "buckets_invalid",
            "zero rejection"
        );
        assert_eq!(
            DurationBuckets::new(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13])
                .expect_err("thirteen exceeds cap")
                .code(),
            "buckets_cardinality",
            "cardinality cap"
        );
    }

    #[test]
    fn from_buckets_keeps_class_counters_bounded() {
        let metrics = ShardedRedMetrics::from_buckets(&[5, 10, 50]).expect("valid buckets");
        assert_eq!(metrics.buckets().as_slice(), &[5, 10, 50], "bounds preserved");
        assert_eq!(metrics.buckets().bucket_for(3), Some(0), "first bucket");
        assert_eq!(metrics.buckets().bucket_for(7), Some(1), "second bucket");
        assert_eq!(metrics.buckets().bucket_for(40), Some(2), "third bucket");
        assert_eq!(metrics.buckets().bucket_for(51), None, "above last bound");
        assert_eq!(metrics.record_on(0, 200, 3), StatusClass::Success, "2xx");
        assert_eq!(metrics.record_on(1, 404, 9), StatusClass::ClientError, "4xx");
        assert_eq!(metrics.record_on(2, 503, 41), StatusClass::ServerError, "5xx");
        assert_eq!(metrics.record_on(3, 302, 7), StatusClass::Other, "other");
        let classes = metrics.class_snapshot();
        assert_eq!(classes.success, 1, "one 2xx");
        assert_eq!(classes.client_error, 1, "one 4xx");
        assert_eq!(classes.server_error, 1, "one 5xx");
        assert_eq!(metrics.snapshot_total().requests, 4, "other still counted");
    }

    #[test]
    fn linear_and_exponential_builders_validate_and_generate_bounds() {
        let lin = DurationBuckets::linear(10, 20, 4).expect("linear");
        assert_eq!(lin.as_slice(), &[10, 30, 50, 70]);
        assert!(DurationBuckets::linear(0, 10, 3).is_err());
        assert!(DurationBuckets::linear(10, 0, 3).is_err());

        let exp = DurationBuckets::exponential(5, 2, 1, 5).expect("exp");
        assert_eq!(exp.as_slice(), &[5, 10, 20, 40, 80]);
        assert!(DurationBuckets::exponential(5, 1, 1, 3).is_err());
        assert!(DurationBuckets::exponential(5, 2, 0, 3).is_err());
    }
}
