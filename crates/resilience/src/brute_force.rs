//! Progressive brute-force lockout with bounded in-memory state.

use alloc::collections::BTreeMap;
use alloc::string::String;

use crate::error::ResilienceError;

/// Default maximum number of tracked `(endpoint, actor)` records.
pub(crate) const DEFAULT_MAX_TRACKED: usize = 4_096;

/// Canonical brute-force bucket key: endpoint without query or fragment,
/// length-prefixed so endpoint/actor boundaries cannot collide.
fn brute_key(endpoint: &str, actor: &str) -> String {
    let ep = endpoint.split(['?', '#']).next().unwrap_or(endpoint);
    alloc::format!("{}:{}|{}:{}", ep.len(), ep, actor.len(), actor)
}

/// Progressive brute-force protector keyed by `(endpoint, actor)`.
#[derive(Debug, Clone)]
pub struct BruteForceProtector {
    max_failures: u32,
    base_lock_ms: u64,
    max_entries: usize,
    entries: BTreeMap<String, (u32, u64)>,
}

impl BruteForceProtector {
    /// Creates a [`BruteForceProtector`] with the default record cap.
    pub const fn new(max_failures: u32, base_lock_ms: u64) -> Self {
        Self {
            max_failures,
            base_lock_ms,
            max_entries: DEFAULT_MAX_TRACKED,
            entries: BTreeMap::new(),
        }
    }

    /// Caps tracked `(endpoint, actor)` records (`0` clamps to `1`).
    ///
    /// When a new key arrives at the cap, expired locks (where `now_ms >= until_ms`)
    /// are swept first; if all records remain live, the record with the smallest
    /// `(locked_until_ms, key)` is evicted deterministically and the caller's
    /// key budget is expected to bound attacker-controlled cardinality.
    #[must_use]
    pub fn with_max_entries(mut self, max_entries: usize) -> Self {
        self.max_entries = max_entries.max(1);
        self
    }

    /// Returns how many `(endpoint, actor)` records are tracked.
    #[must_use]
    pub fn tracked(&self) -> usize {
        self.entries.len()
    }

    fn make_room(&mut self, now_ms: u64) {
        if self.entries.len() < self.max_entries {
            return;
        }
        self.entries
            .retain(|_, (_, until_ms)| *until_ms == 0 || *until_ms > now_ms);
        while self.entries.len() >= self.max_entries {
            let victim = self
                .entries
                .iter()
                .min_by_key(|(key, (_, until_ms))| (*until_ms, key.as_str()))
                .map(|(key, _)| key.clone());
            let Some(victim) = victim else {
                break;
            };
            self.entries.remove(&victim);
        }
    }

    /// Checks whether `(endpoint, actor)` is currently locked out at `now_ms`.
    ///
    /// # Errors
    ///
    /// Returns [`ResilienceError::BruteForceLocked`] while locked.
    pub fn check(&self, endpoint: &str, actor: &str, now_ms: u64) -> Result<(), ResilienceError> {
        let key = brute_key(endpoint, actor);
        if let Some(&(_, until_ms)) = self.entries.get(&key)
            && now_ms < until_ms
        {
            return Err(ResilienceError::BruteForceLocked);
        }
        Ok(())
    }

    /// Records a failed authentication attempt.
    pub fn record_failure(&mut self, endpoint: &str, actor: &str, now_ms: u64) {
        let key = brute_key(endpoint, actor);
        if !self.entries.contains_key(&key) {
            self.make_room(now_ms);
        }
        let entry = self.entries.entry(key).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(1);
        if entry.0 >= self.max_failures {
            let exp = entry.0.saturating_sub(self.max_failures).min(6);
            let lock = self.base_lock_ms.saturating_mul(1_u64 << exp);
            entry.1 = now_ms.saturating_add(lock);
        }
    }

    /// Clears failure history upon successful authentication.
    pub fn record_success(&mut self, endpoint: &str, actor: &str) {
        let key = brute_key(endpoint, actor);
        self.entries.remove(&key);
    }
}

#[cfg(test)]
mod tests {
    use super::BruteForceProtector;

    #[test]
    fn bounded_state_sweeps_expired_and_evicts_deterministically() {
        let mut protector = BruteForceProtector::new(2, 1_000).with_max_entries(2);
        protector.record_failure("login", "a", 0);
        protector.record_failure("login", "a", 0);
        protector.record_failure("login", "b", 0);
        protector.record_failure("login", "b", 0);
        assert_eq!(protector.tracked(), 2);
        protector.record_failure("login", "c", 1);
        assert_eq!(protector.tracked(), 2, "cap keeps state bounded");
        assert!(protector.check("login", "b", 1).is_err(), "live failure state retained");
        assert!(protector.check("login", "a", 1).is_ok(), "deterministic eviction frees one slot");
        let mut expired = BruteForceProtector::new(2, 10).with_max_entries(1);
        expired.record_failure("login", "x", 0);
        expired.record_failure("login", "x", 0);
        expired.record_failure("login", "y", 100);
        assert_eq!(expired.tracked(), 1, "expired lock swept before cap eviction");
        let mut many = BruteForceProtector::new(2, 100).with_max_entries(8);
        for index in 0..100 {
            many.record_failure("login", &alloc::format!("user-{index}"), 0);
        }
        assert_eq!(many.tracked(), 8, "arbitrary actors never grow state beyond cap");
    }
}
