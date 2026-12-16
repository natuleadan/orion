#![allow(missing_docs, reason = "integration test")]

use orion_resilience::AlignedPeriodLimiter;

#[test]
fn aligned_windows_roll_over_on_epoch_boundaries_not_first_hit() {
    let mut limiter = AlignedPeriodLimiter::new(2, 1000);
    assert_eq!(limiter.check_and_consume("sms", 900).expect("first in window"), 1);
    assert_eq!(limiter.check_and_consume("sms", 950).expect("second in window"), 0);
    assert!(limiter.check_and_consume("sms", 990).is_err(), "third attempt in the same aligned window is rejected");
    assert_eq!(limiter.check_and_consume("sms", 1000).expect("next aligned window"), 1);
    assert_eq!(limiter.window_resets_in_ms(1000), 1000, "rollover distance at a boundary");
    assert_eq!(limiter.window_resets_in_ms(1250), 750, "rollover distance mid-window");
}

#[test]
fn rejected_attempts_are_counted_and_other_keys_are_independent() {
    let mut limiter = AlignedPeriodLimiter::new(1, 60_000);
    assert_eq!(limiter.check_and_consume("a", 10).expect("first"), 0);
    assert!(limiter.check_and_consume("a", 20).is_err(), "second attempt rejected");
    assert!(limiter.check_and_consume("a", 30).is_err(), "rejected attempts stay counted, window does not extend");
    assert_eq!(limiter.remaining("a", 40), 0);
    assert_eq!(limiter.check_and_consume("b", 40).expect("other key fresh"), 0);
    assert_eq!(limiter.remaining("a", 60_000), 1, "next aligned window restores the quota");
    limiter.reset("a");
    assert_eq!(limiter.remaining("a", 40), 1, "reset drops the bucket");
    assert_eq!(AlignedPeriodLimiter::new(1, 0).period_ms(), 1, "zero period clamps to 1");
}
