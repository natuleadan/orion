    use super::{TripPhase, CallOutcome, TripGate, IsolatedCall, TumblingPolicy};
    use crate::error::ResilienceError;

    #[test]
    fn panic_is_isolated_and_trips_the_breaker() {
        let mut breaker = TripGate::new(1, 1_000);
        let panicked = breaker.call_isolated(0, None, || -> u32 { panic!("guarded call failed") });
        assert!(matches!(panicked, IsolatedCall::Panicked));
        assert_eq!(breaker.state(), TripPhase::Open);
        assert_eq!(breaker.transitions(), &[(TripPhase::Closed, TripPhase::Open)]);

        let mut invoked = false;
        let rejected = breaker.call_isolated(10, None, || {
            invoked = true;
            1_u32
        });
        assert_eq!(rejected, IsolatedCall::Rejected(ResilienceError::GateLatched));
        assert!(!invoked, "rejected calls must not invoke the closure");
        assert_eq!(breaker.transitions_total(), 1);

        let recovered = breaker.call_isolated(1_000, None, || 7_u32);
        assert_eq!(recovered, IsolatedCall::Completed(7));
        assert_eq!(breaker.state(), TripPhase::Closed);
        assert_eq!(breaker.transitions_total(), 3);
    }

    #[test]
    fn tumbling_window_trips_only_at_minimum_and_ratio() {
        let policy = TumblingPolicy { min_requests: 4, ratio_permille: 500, window_ms: 60_000 };
        let mut breaker = TripGate::new(100, 30_000).with_tumbling_policy(policy);
        for at in [0_u64, 1, 2] {
            breaker.record_outcome(CallOutcome::ServerFailure, at, None);
            assert_eq!(breaker.state(), TripPhase::Closed, "below the minimum never trips");
        }
        breaker.record_outcome(CallOutcome::ServerFailure, 3, None);
        assert_eq!(breaker.state(), TripPhase::Open, "4/4 failures at 100% trips the tumbling window");

        let mut mixed = TripGate::new(100, 30_000).with_tumbling_policy(policy);
        for (at, outcome) in [(0_u64, CallOutcome::ServerFailure), (1, CallOutcome::Success), (2, CallOutcome::ServerFailure), (3, CallOutcome::Success)] {
            mixed.record_outcome(outcome, at, None);
        }
        assert_eq!(mixed.state(), TripPhase::Closed, "50% at the ratio boundary with successes does not trip early");
    }

    #[test]
    fn release_probe_frees_the_half_open_slot() {
        let mut breaker = TripGate::new(1, 1_000);
        breaker.open(0, None);
        assert!(breaker.allow(1_000, None).is_ok(), "probe admitted after cooldown");
        assert!(breaker.probe_in_flight(), "probe slot marked in flight");
        assert!(breaker.allow(1_000, None).is_err(), "concurrent probe rejected while in flight");
        breaker.release_probe();
        assert!(!breaker.probe_in_flight(), "released slot is free");
        assert!(breaker.allow(1_000, None).is_ok(), "released slot admits a new probe");
    }

    #[test]
    fn half_open_probe_is_single_flight() {
        let mut breaker = TripGate::new(1, 1_000);
        breaker.open(0, None);
        assert!(breaker.allow(1_000, None).is_ok(), "first probe admitted after cooldown");
        assert!(breaker.allow(1_000, None).is_err(), "concurrent probe rejected while one is in flight");
        breaker.record_outcome(CallOutcome::Success, 1_000, None);
        assert_eq!(breaker.state(), TripPhase::Closed, "successful probe closes the circuit");
        assert!(breaker.allow(1_001, None).is_ok(), "normal traffic resumes after the probe");
    }

    #[test]
    fn transition_history_is_bounded_but_total_counts_every_transition() {
        let mut breaker = TripGate::new(1, 1_000);
        for tick in 0_u64..100 {
            breaker.open(tick, None);
            breaker.record_outcome(CallOutcome::Success, tick, None);
        }
        assert_eq!(breaker.transitions_total(), 200, "total counts every transition");
        assert_eq!(breaker.transitions().len(), 64, "diagnostic history keeps the latest window");
        assert_eq!(breaker.transitions().last(), Some(&(TripPhase::Open, TripPhase::Closed)));
    }
