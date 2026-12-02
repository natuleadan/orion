//! Facade-level deterministic seeding.
//!
//! Deterministic seeding: builds the seed from [`Clock`] plus [`EntropySource`];
//! this module wires that plan at the composition root so multi-subscriber
//! fan-out and mesh delivery share one auditable order.

use orion_contracts::{Clock, EntropySource};

/// Derives the facade tick order for `jobs` at `tick`.
#[must_use]
pub fn order_jobs_for_tick(
    clock: &dyn Clock,
    entropy: &mut dyn EntropySource,
    tick: u64,
    jobs: &[&str],
) -> Vec<String> {
    orion_runtime::deterministic::deterministic_order_from(clock, entropy, tick, jobs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use orion_contracts::test_util::SyntheticClock;

    struct FixedEntropy(u64);

    impl EntropySource for FixedEntropy {
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            let bytes = self.0.to_le_bytes();
            for (slot, byte) in dest.iter_mut().enumerate() {
                *byte = bytes[slot % bytes.len()];
            }
        }
    }

    #[test]
    fn same_seed_and_tick_give_same_order() {
        let clock = SyntheticClock::new(120_000);
        let mut first = FixedEntropy(0x5eed);
        let mut second = FixedEntropy(0x5eed);
        let jobs = ["a", "b", "c", "d"];
        assert_eq!(
            order_jobs_for_tick(&clock, &mut first, 7, &jobs),
            order_jobs_for_tick(&clock, &mut second, 7, &jobs)
        );
    }

    #[test]
    fn different_entropy_diverges_order() {
        let clock = SyntheticClock::new(120_000);
        let mut first = FixedEntropy(1);
        let mut second = FixedEntropy(2);
        let jobs = ["a", "b", "c", "d", "e", "f", "g", "h"];
        assert_ne!(
            order_jobs_for_tick(&clock, &mut first, 7, &jobs),
            order_jobs_for_tick(&clock, &mut second, 7, &jobs)
        );
    }
}
