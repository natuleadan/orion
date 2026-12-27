//! Bounded in-memory lockout state tests.

use alloc::format;

use super::{DEFAULT_MAX_ENTRIES, DEFAULT_MAX_ATTEMPTS, MfaLockout};

#[test]
fn default_constructor_uses_safe_cap_and_budgets() {
    assert_eq!(DEFAULT_MAX_ENTRIES, 10_000);
    let mut lockout = MfaLockout::default();
    for _ in 0..DEFAULT_MAX_ATTEMPTS - 1 {
        lockout.record_failure("alice", 0);
    }
    assert!(lockout.check("alice", 1).is_ok(), "default does not lock before budget");
    lockout.record_failure("alice", 1);
    assert!(lockout.check("alice", 2).is_err(), "default locks at the configured budget");
    assert_eq!(MfaLockout::with_defaults().tracked(), 0);
}

#[test]
fn zero_cap_clamps_to_one_and_arbitrary_subjects_stay_bounded() {
    let mut single = MfaLockout::new(1, 60_000, 60_000).with_max_entries(0);
    single.record_failure("first", 0);
    single.record_failure("second", 0);
    assert!(single.tracked() <= 1, "zero cap clamps to one tracked subject");
    assert!(single.check("second", 1).is_err(), "latest subject remains tracked");

    let mut bounded = MfaLockout::new(1, 60_000, 60_000).with_max_entries(8);
    for index in 0..100 {
        bounded.record_failure(&format!("user-{index}"), 0);
    }
    assert_eq!(bounded.tracked(), 8, "attacker-controlled usernames cannot grow state past cap");
    assert!(bounded.check("user-99", 1).is_err(), "newest live lock retained");
    assert!(bounded.check("user-0", 1).is_ok(), "deterministic eviction drops the oldest tie");
}

#[test]
fn expired_records_swept_at_cap_and_live_entries_evict_deterministically() {
    let mut lockout = MfaLockout::new(1, 100, 100).with_max_entries(2);
    lockout.record_failure("expired-a", 0);
    lockout.record_failure("expired-b", 0);
    assert_eq!(lockout.tracked(), 2);
    lockout.record_failure("fresh", 500);
    assert_eq!(lockout.tracked(), 1, "expired records swept before eviction");
    assert!(lockout.check("fresh", 501).is_err());

    let mut live = MfaLockout::new(1, 10_000, 10_000).with_max_entries(2);
    live.record_failure("a", 0);
    live.record_failure("b", 0);
    live.record_failure("c", 0);
    assert_eq!(live.tracked(), 2);
    assert!(live.check("b", 1).is_err() && live.check("c", 1).is_err());
    assert!(live.check("a", 1).is_ok(), "oldest lock-line tie evicted deterministically");
}
