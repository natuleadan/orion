//! Opt-in persistent HTTP/1.x connection lifetime cap with optional jitter.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

static NEXT_CONN_SEED: AtomicU64 = AtomicU64::new(1);

/// Allocates a monotonically increasing per-connection seed for jitter calculation.
#[must_use]
pub(crate) fn next_connection_seed() -> u64 {
    NEXT_CONN_SEED.fetch_add(1, Ordering::Relaxed)
}

/// Opt-in lifetime cap for a persistent HTTP/1.x connection.
///
/// # Examples
///
/// ```
/// use orion_server::ConnectionLifetime;
/// let lifetime = ConnectionLifetime::new().with_max_age_ms(60_000).with_jitter_ms(5_000);
/// assert_eq!(lifetime.max_age_ms, Some(60_000), "max age stored");
/// assert_eq!(lifetime.jitter_ms, 5_000, "jitter stored");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
#[non_exhaustive]
pub struct ConnectionLifetime {
    /// Maximum connection age in milliseconds; `None` disables the cap.
    pub max_age_ms: Option<u64>,
    /// Optional deterministic per-connection jitter ceiling in milliseconds (default `0`).
    pub jitter_ms: u64,
}

impl ConnectionLifetime {
    /// Creates a disabled lifetime cap.
    #[must_use]
    pub const fn new() -> Self {
        Self { max_age_ms: None, jitter_ms: 0 }
    }

    /// Enables the cap; zero closes the connection after its first response.
    #[must_use]
    pub const fn with_max_age_ms(mut self, max_age_ms: u64) -> Self {
        self.max_age_ms = Some(max_age_ms);
        self
    }

    /// Adds up to `jitter_ms` deterministic per-connection spread to avoid synchronized reconnect storms.
    #[must_use]
    pub const fn with_jitter_ms(mut self, jitter_ms: u64) -> Self {
        self.jitter_ms = jitter_ms;
        self
    }

    /// Returns whether `elapsed` has reached the base maximum age (without jitter).
    #[must_use]
    pub fn is_expired(&self, elapsed: Duration) -> bool {
        self.max_age_ms
            .is_some_and(|max_age_ms| elapsed >= Duration::from_millis(max_age_ms))
    }

    /// Computes the effective maximum age for one connection identified by `conn_seed`.
    #[must_use]
    pub fn effective_max_age(&self, conn_seed: u64) -> Option<Duration> {
        let base_ms = self.max_age_ms?;
        let spread = if self.jitter_ms == 0 {
            0
        } else {
            let mixed = mix_seed(conn_seed);
            let span = self.jitter_ms.saturating_add(1);
            if span == 0 { 0 } else { mixed % span }
        };
        Some(Duration::from_millis(base_ms.saturating_add(spread)))
    }

    /// Returns whether `elapsed` has reached the jitter-adjusted maximum age for `conn_seed`.
    #[must_use]
    pub fn is_expired_for(&self, elapsed: Duration, conn_seed: u64) -> bool {
        self.effective_max_age(conn_seed).is_some_and(|cap| elapsed >= cap)
    }
}

const fn mix_seed(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jitter_spreads_effective_max_age_within_bounds() {
        let lifetime = ConnectionLifetime::new().with_max_age_ms(1_000).with_jitter_ms(250);
        let mut distinct = std::collections::BTreeSet::new();
        for seed in 1..=64 {
            let cap = lifetime.effective_max_age(seed).expect("cap present");
            assert!(cap >= Duration::from_millis(1_000), "below base");
            assert!(cap <= Duration::from_millis(1_250), "above base + jitter");
            distinct.insert(cap);
        }
        assert!(distinct.len() > 8, "expected spread across connection seeds");
    }

    #[test]
    fn disabled_lifetime_never_expires_even_with_jitter() {
        let lifetime = ConnectionLifetime::new().with_jitter_ms(500);
        assert!(lifetime.effective_max_age(42).is_none());
        assert!(!lifetime.is_expired_for(Duration::from_secs(999), 42));
    }
}
