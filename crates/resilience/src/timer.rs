//! Bounded timing wheel for deterministic delayed work.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

/// A deterministic timing wheel keyed by absolute millisecond deadlines.
///
/// # Examples
///
/// ```
/// use orion_resilience::DeadlineWheel;
///
/// let mut wheel = DeadlineWheel::new();
/// assert!(wheel.schedule(1_000, "job-1"));
/// assert_eq!(wheel.due(1_000), vec!["job-1"]);
/// ```
#[derive(Debug, Clone)]
pub struct DeadlineWheel {
    slots: BTreeMap<u64, Vec<String>>,
    scheduled: BTreeSet<String>,
    deadline_of: BTreeMap<String, u64>,
    max_entries: usize,
}

/// Default bound on simultaneously scheduled ids.
pub const DEFAULT_MAX_ENTRIES: usize = 10_000;

impl Default for DeadlineWheel {
    fn default() -> Self {
        Self::new()
    }
}

impl DeadlineWheel {
    /// Creates an empty wheel.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_resilience::DeadlineWheel;
    ///
    /// let mut wheel = DeadlineWheel::new();
    /// assert_eq!(wheel.due(0).len(), 0);
    /// ```
    #[must_use]
    pub fn new() -> Self {
        Self {
            slots: BTreeMap::new(),
            scheduled: BTreeSet::new(),
            deadline_of: BTreeMap::new(),
            max_entries: DEFAULT_MAX_ENTRIES,
        }
    }

    /// Bounds simultaneously scheduled ids; scheduling beyond the
    /// bound returns `false` without inserting. A bound of zero is
    /// treated as one.
    #[must_use]
    pub fn with_max_entries(mut self, max_entries: usize) -> Self {
        self.max_entries = max_entries.max(1);
        self
    }

    /// Returns how many ids are currently scheduled.
    #[must_use]
    pub fn len(&self) -> usize {
        self.scheduled.len()
    }

    /// Returns whether nothing is scheduled.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.scheduled.is_empty()
    }

    /// Schedules `id` at `at_ms`; returns `false` when already
    /// scheduled or when the entry bound is reached.
    #[must_use]
    pub fn schedule(&mut self, at_ms: u64, id: &str) -> bool {
        if self.scheduled.contains(id) || self.scheduled.len() >= self.max_entries {
            return false;
        }
        let owned = String::from(id);
        self.scheduled.insert(owned.clone());
        self.deadline_of.insert(owned.clone(), at_ms);
        self.slots.entry(at_ms).or_default().push(owned);
        true
    }

    /// Removes a scheduled id before its deadline.
    #[must_use]
    pub fn cancel(&mut self, id: &str) -> bool {
        if !self.scheduled.remove(id) {
            return false;
        }
        if let Some(deadline) = self.deadline_of.remove(id) {
            let mut slot_empty = false;
            if let Some(ids) = self.slots.get_mut(&deadline) {
                if let Some(index) = ids.iter().position(|value| value == id) {
                    ids.remove(index);
                }
                slot_empty = ids.is_empty();
            }
            if slot_empty {
                self.slots.remove(&deadline);
            }
        }
        true
    }

    /// Drains all ids whose deadline is at or before `now_ms`; returned ids are sorted.
    #[must_use]
    pub fn due(&mut self, now_ms: u64) -> Vec<String> {
        let ready: Vec<u64> = self.slots.range(..=now_ms).map(|(deadline, _ids)| *deadline).collect();
        let mut out = Vec::new();
        for deadline in ready {
            if let Some(ids) = self.slots.remove(&deadline) {
                for id in ids {
                    self.scheduled.remove(&id);
                    self.deadline_of.remove(&id);
                    out.push(id);
                }
            }
        }
        out.sort_unstable();
        out
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::String;
    use alloc::vec;

    use super::DeadlineWheel;

    #[test]
    fn schedule_is_bounded_and_reports_capacity() {
        let mut wheel = DeadlineWheel::new().with_max_entries(3);
        assert!(wheel.schedule(100, "a"));
        assert!(wheel.schedule(100, "b"));
        assert!(wheel.schedule(200, "c"));
        assert!(!wheel.schedule(300, "d"), "beyond the bound rejects without inserting");
        assert_eq!(wheel.len(), 3);
        assert!(!wheel.schedule(300, "a"), "duplicate still rejected");
        assert!(wheel.cancel("a"));
        assert!(wheel.schedule(300, "d"), "freed capacity admits again");
    }

    #[test]
    fn default_wheel_bounds_at_ten_thousand_entries() {
        let mut wheel = DeadlineWheel::new();
        for index in 0..10_000_u64 {
            assert!(wheel.schedule(index, &alloc::format!("id-{index}")), "admit {index}");
        }
        assert!(!wheel.schedule(10_000, "overflow"), "default bound holds");
        assert_eq!(wheel.len(), 10_000);
    }
    #[test]
    fn cancel_locates_its_slot_without_touching_neighbours() {
        let mut wheel = DeadlineWheel::new();
        assert!(wheel.schedule(100, "a"));
        assert!(wheel.schedule(200, "b"));
        assert!(wheel.schedule(300, "c"));
        assert!(wheel.cancel("b"), "middle entry cancels");
        assert!(!wheel.cancel("b"), "second cancel reports absence");
        assert_eq!(wheel.due(200), vec![String::from("a")], "window drains only what is due");
        assert_eq!(wheel.due(300), vec![String::from("c")], "cancelled entry never reappears");
        assert!(wheel.schedule(400, "b"), "cancelled id can be scheduled again");
        assert_eq!(wheel.due(400), vec![String::from("b")]);
        assert!(wheel.is_empty(), "wheel drains fully");
    }

}
