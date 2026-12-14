#![cfg(feature = "alloc")]
#![allow(missing_docs, reason = "integration test")]

use orion_contracts::{MonotonicClockPort, Priority};
use orion_wire::{BoundedRingQueue, QueueOverflowPolicy, ReplayWindow64, WireError};

#[derive(Debug)]
struct StubEpochClock(u64);

impl MonotonicClockPort for StubEpochClock {
    fn now_ms(&self) -> u64 {
        self.0
    }
}

#[test]
fn bounded_ring_queue_enforces_overflow_emergency_preemption_and_stale_drop() {
    let mut reject = BoundedRingQueue::with_policy(2, QueueOverflowPolicy::RejectNew);
    reject.push(Priority::Normal, "a").expect("slot 1");
    reject.push(Priority::Normal, "b").expect("slot 2");
    assert_eq!(
        reject.push(Priority::Normal, "c"),
        Err(WireError::FrameTooLarge)
    );
    assert_eq!(reject.len(), 2);

    let mut drop_oldest = BoundedRingQueue::with_policy(2, QueueOverflowPolicy::DropOldest);
    drop_oldest.push(Priority::Normal, "first").expect("slot 1");
    drop_oldest.push(Priority::Normal, "second").expect("slot 2");
    drop_oldest
        .push(Priority::Emergency, "urgent-1")
        .expect("emergency preempts normal");
    drop_oldest
        .push(Priority::Emergency, "urgent-2")
        .expect("second emergency preempts remaining normal");
    assert_eq!(drop_oldest.pop(), Some((Priority::Emergency, "urgent-1")));
    assert_eq!(drop_oldest.pop(), Some((Priority::Emergency, "urgent-2")));
    assert!(drop_oldest.is_empty());

    let mut timed = BoundedRingQueue::with_policy(4, QueueOverflowPolicy::RejectNew);
    timed
        .push_with_deadline(Priority::Normal, "stale", 100, 50)
        .expect("stale item");
    timed
        .push_with_deadline(Priority::Normal, "fresh", 140, 50)
        .expect("fresh item");
    let evicted = timed.drain_stale(&StubEpochClock(160));
    assert_eq!(evicted, 1);
    assert_eq!(timed.pop(), Some((Priority::Normal, "fresh")));
}

#[test]
fn replay_window_64_enforces_sliding_window_and_u64_max_rotation_lock() {
    let mut win = ReplayWindow64::new();
    assert_eq!(win.check_and_record(0), Err(WireError::ReplayDetected));
    win.check_and_record(100).expect("seq 100");
    win.check_and_record(95).expect("out of order within window");
    assert_eq!(win.check_and_record(95), Err(WireError::ReplayDetected));
    assert_eq!(win.check_and_record(30), Err(WireError::ReplayDetected));

    win.check_and_record(u64::MAX).expect("max seq triggers rotation lock");
    assert!(win.needs_rotation());
    assert_eq!(
        win.check_and_record(u64::MAX - 1),
        Err(WireError::RotationRequired)
    );
    win.reset_for_rekey();
    assert!(!win.needs_rotation());
    win.check_and_record(1).expect("fresh key accepts seq 1");
}
