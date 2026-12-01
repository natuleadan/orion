//! Fixed-seed deterministic ordering for parallel work waves.

use orion_contracts::{Clock, EntropySource};

const GAMMA: u64 = 0x9e37_79b9_7f4a_7c15;

fn mix(value: u64) -> u64 {
    let mut z = value.wrapping_add(GAMMA);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Returns a deterministic permutation of `0..len` for a seed and tick.
///
/// # Examples
///
/// ```
/// use orion_runtime::deterministic::deterministic_order;
///
/// assert_eq!(deterministic_order(0x5eed_1234, 7, 3), vec![0, 1, 2]);
/// ```
#[must_use]
pub fn deterministic_order(seed: u64, tick: u64, len: usize) -> Vec<usize> {
    let base = seed ^ ((tick & 0xffff_ffff).wrapping_mul(GAMMA));
    let mut keyed: Vec<(u64, usize)> = (0..len)
        .map(|index| {
            let raw = u64::try_from(index).unwrap_or(0);
            (mix(base ^ raw), index)
        })
        .collect();
    keyed.sort_by_key(|(key, index)| (*key, *index));
    keyed.into_iter().map(|(_, index)| index).collect()
}

/// Orders job names using the same permutation as [`deterministic_order`].
///
/// # Examples
///
/// ```
/// use orion_runtime::deterministic::deterministic_job_order;
///
/// assert_eq!(
///     deterministic_job_order(0x5eed_1234, 7, &["a", "b", "c"]),
///     vec!["a", "b", "c"]
/// );
/// ```
#[must_use]
pub fn deterministic_job_order<'a>(seed: u64, tick: u64, jobs: &'a [&'a str]) -> Vec<&'a str> {
    deterministic_order(seed, tick, jobs.len())
        .into_iter()
        .map(|index| jobs[index])
        .collect()
}

/// Derives the seed from a [`Clock`] and an [`EntropySource`], then orders job names.
///
/// The production consumer of this plan belongs to the facade layer, not the
/// runtime; this function only computes the deterministic order.
///
/// # Examples
///
/// ```
/// use orion_contracts::{Clock, EntropySource};
/// use orion_contracts::test_util::SyntheticClock;
/// use orion_runtime::deterministic::deterministic_order_from;
///
/// struct FixedEntropy;
/// impl EntropySource for FixedEntropy {
///     fn fill_bytes(&mut self, dest: &mut [u8]) {
///         for (index, byte) in dest.iter_mut().enumerate() {
///             *byte = u8::try_from(index).unwrap_or(0);
///         }
///     }
/// }
///
/// let clock = SyntheticClock::new(120_000);
/// let mut entropy = FixedEntropy;
/// let order = deterministic_order_from(&clock, &mut entropy, 7, &["a", "b", "c"]);
/// assert_eq!(order.len(), 3);
/// ```
pub fn deterministic_order_from(
    clock: &dyn Clock,
    entropy: &mut dyn EntropySource,
    tick: u64,
    jobs: &[&str],
) -> Vec<String> {
    let mut bytes = [0_u8; 8];
    entropy.fill_bytes(&mut bytes);
    let from_entropy = u64::from_le_bytes(bytes);
    let from_clock = u64::try_from(clock.now_millis()).unwrap_or(0);
    let seed = mix(from_entropy ^ from_clock);
    deterministic_job_order(seed, tick, jobs)
        .into_iter()
        .map(String::from)
        .collect()
}
