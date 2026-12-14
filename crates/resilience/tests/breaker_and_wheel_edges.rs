#![allow(missing_docs, reason = "integration test")]

use orion_resilience::{TripPhase, CallOutcome, TripGate, DeadlineWheel};

#[test]
fn breaker_isolates_panics_as_failures_and_recovers_without_poisoning() {
    let mut breaker = TripGate::new(2, 100);
    assert_eq!(breaker.state(), TripPhase::Closed);

    for attempt in 0..2 {
        let panicked = std::panic::catch_unwind(|| {
            panic!("simulated panic #{attempt}");
        });
        assert!(panicked.is_err());
        breaker.record_outcome(CallOutcome::ServerFailure, 10 + attempt * 5, None);
    }

    assert_eq!(breaker.state(), TripPhase::Open);
    assert!(breaker.allow(50, None).is_err());
    assert!(
        breaker.allow(120, None).is_ok(),
        "half-open probe must be admitted after cooldown"
    );
    breaker.record_outcome(CallOutcome::Success, 121, None);
    assert_eq!(breaker.state(), TripPhase::Closed);
}

#[test]
fn timing_wheel_delivers_multiple_tasks_at_same_tick_without_aliasing() {
    let mut wheel = DeadlineWheel::new();
    assert!(wheel.schedule(25, "task-a"));
    assert!(!wheel.schedule(25, "task-a"));
    assert!(wheel.schedule(25, "task-b"));
    assert!(wheel.schedule(25, "task-c"));
    assert!(wheel.schedule(50, "task-d"));

    assert_eq!(wheel.due(24).len(), 0);
    let mut due_25 = wheel.due(25);
    due_25.sort_unstable();
    assert_eq!(due_25, vec!["task-a", "task-b", "task-c"]);
    assert_eq!(wheel.due(25).len(), 0);
    assert_eq!(wheel.due(50), vec!["task-d"]);
}
