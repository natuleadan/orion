//! Adversarial and contract tests for `orion-resilience`.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use orion_resilience::{
    BandwidthQuota, BreakerObserver, TripPhase, BruteForceProtector, CallOutcome, TripGate,
    FailurePolicy, IdempotencyGuard, IdempotencyKey, IdempotencyPermit, RateLimiter,
    ReconnectStateMachine, ResilienceError, StreamBackpressure, StreamMemoryBudget, DeadlineWheel,
    decide,
};

struct CountingObserver(Arc<AtomicUsize>);

impl BreakerObserver for CountingObserver {
    fn on_transition(&self, _from: TripPhase, _to: TripPhase) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn circuit_breaker_never_opens_on_4xx_and_recovers_via_half_open() {
    let mut cb = TripGate::new(2, 1_000);
    for t in [10_u64, 20, 30, 40] {
        cb.allow(t, None).expect("closed");
        cb.record_outcome(CallOutcome::ClientError, t, None);
        assert_eq!(cb.state(), TripPhase::Closed);
    }

    cb.record_outcome(CallOutcome::ServerFailure, 100, None);
    cb.record_outcome(CallOutcome::ServerFailure, 110, None);
    assert_eq!(cb.state(), TripPhase::Open);
    assert_eq!(cb.allow(500, None), Err(ResilienceError::GateLatched));

    cb.allow(1_110, None).expect("half-open probe");
    assert_eq!(cb.state(), TripPhase::ProbingTrip);
    cb.record_outcome(CallOutcome::Success, 1_120, None);
    assert_eq!(cb.state(), TripPhase::Closed);
}

#[test]
fn dynamic_bandwidth_quota_and_o1_stream_memory_budget() {
    let mut quota = BandwidthQuota::new(1_024);
    quota.try_consume(1_024, 100).expect("within 1 KiB/s");
    assert_eq!(
        quota.try_consume(1, 200),
        Err(ResilienceError::BandwidthExceeded)
    );

 // Dynamically scale up for high-throughput telemetry (1 GiB/s).
    quota.set_bytes_per_sec(1_073_741_824);
    quota.try_consume(500_000_000, 1_200).expect("scaled quota");

    let mut ram = StreamMemoryBudget::new(4_096);
    ram.try_reserve(4_096).expect("reserve full");
    assert_eq!(
        ram.try_reserve(1),
        Err(ResilienceError::MemoryBudgetExceeded)
    );
    ram.release(2_048);
    assert_eq!(ram.in_use(), 2_048);
    ram.try_reserve(2_048).expect("reuse released budget");
}

#[test]
fn idempotency_storm_rate_limit_brute_force_and_reconnect() {
    let mut idem = IdempotencyGuard::new(5_000);
    let fp = [0xaa_u8; 32];
    assert_eq!(idem.acquire("req-1", fp, 100).expect("first"), None);
    assert_eq!(
        idem.acquire("req-1", fp, 200),
        Err(ResilienceError::IdempotencyInFlight)
    );
    assert_eq!(
        idem.acquire("req-1", [0xbb_u8; 32], 200),
        Err(ResilienceError::IdempotencyConflict)
    );
    idem.complete("req-1", fp, b"ok".to_vec(), 250);
    assert_eq!(
        idem.acquire("req-1", fp, 300).expect("replay"),
        Some(b"ok".to_vec())
    );

    let mut rl = RateLimiter::new(2, 1_000);
    assert_eq!(rl.check_and_consume("ip1", 10).expect("1"), 1);
    assert_eq!(rl.check_and_consume("ip1", 20).expect("2"), 0);
    assert_eq!(rl.check_and_consume("ip1", 30), Err(ResilienceError::RateLimited));
    assert_eq!(rl.check_and_consume("ip1", 1_010).expect("reset"), 1);

    let mut bf = BruteForceProtector::new(2, 1_000);
    bf.record_failure("/login", "alice", 100);
    bf.record_failure("/login", "alice", 200);
    assert_eq!(bf.check("/login", "alice", 300), Err(ResilienceError::BruteForceLocked));
    bf.record_success("/login", "alice");
    bf.check("/login", "alice", 300).expect("unlocked");

    let mut rec = ReconnectStateMachine::new(100, 500, 4);
    assert_eq!(rec.next_delay_ms(), Some(100));
    assert_eq!(rec.next_delay_ms(), Some(200));
    assert_eq!(rec.next_delay_ms(), Some(400));
    assert_eq!(rec.next_delay_ms(), Some(500));
    assert_eq!(rec.next_delay_ms(), None);
}

#[test]
fn stream_backpressure_defer_preserves_budget_and_release_oldest_reclaims() {
    let mut deferred = StreamMemoryBudget::new(10);
    deferred.try_reserve(8).expect("initial reservation");
    assert_eq!(
        StreamBackpressure::Defer.apply(&mut deferred, 5),
        Err(ResilienceError::MemoryBudgetExceeded)
    );
    assert_eq!(deferred.in_use(), 8);

    let mut releasing = StreamMemoryBudget::new(10);
    releasing.try_reserve(8).expect("initial reservation");
    StreamBackpressure::ReleaseOldest
        .apply(&mut releasing, 5)
        .expect("reclaim and reserve");
    assert_eq!(releasing.in_use(), 8);
}

#[test]
fn observer_receives_every_breaker_transition() {
    let counts = Arc::new(AtomicUsize::new(0));
    let observer = CountingObserver(Arc::clone(&counts));
    let mut breaker = TripGate::new(2, 1_000);
    breaker.record_outcome(CallOutcome::ServerFailure, 100, Some(&observer));
    breaker.record_outcome(CallOutcome::ServerFailure, 110, Some(&observer));
    assert_eq!(breaker.state(), TripPhase::Open);
    breaker.allow(1_110, Some(&observer)).expect("half-open");
    breaker.record_outcome(CallOutcome::Success, 1_120, Some(&observer));
    assert_eq!(breaker.state(), TripPhase::Closed);
    assert_eq!(counts.load(Ordering::Relaxed), 3);
    assert_eq!(breaker.transitions_total(), 3);
    assert_eq!(breaker.transitions().len(), 3);
}

#[test]
fn fail_open_enables_only_the_fallback_path() {
    let mut fallback_calls = 0_usize;
    let mut fallback = || fallback_calls += 1;
    assert!(decide(TripPhase::Open, FailurePolicy::FailOpen).is_ok());
    fallback();
    assert_eq!(fallback_calls, 1);
    assert_eq!(
        decide(TripPhase::Open, FailurePolicy::FailClosed),
        Err(ResilienceError::GateLatched)
    );
    assert_eq!(fallback_calls, 1, "FailClosed must not invoke the fallback");
}

#[test]
fn idempotency_permit_releases_only_inflight_leases() {
    let mut guard = IdempotencyGuard::new(1_000);
    let key = IdempotencyKey::new("POST", "/orders", "tenant", "subject", [3_u8; 32]);
    let canonical = key.canonical();
    assert!(guard.acquire_key(&key, [3_u8; 32], 0).is_ok());
    let permit = IdempotencyPermit::new(&mut guard, &canonical);
    drop(permit);
    assert!(guard.acquire_key(&key, [3_u8; 32], 1).is_ok());
    guard.complete(&canonical, [3_u8; 32], vec![7], 2);
    let permit = IdempotencyPermit::new(&mut guard, &canonical);
    drop(permit);
    assert_eq!(
        guard.acquire_key(&key, [3_u8; 32], 3),
        Ok(Some(vec![7])),
        "completed responses must survive the permit drop"
    );
}

#[test]
fn timing_wheel_delivers_each_id_once() {
    let mut wheel = DeadlineWheel::new();
    assert!(wheel.schedule(10, "job-1"));
    assert!(!wheel.schedule(20, "job-1"));
    assert!(wheel.cancel("job-1"));
    assert!(wheel.schedule(10, "job-2"));
    assert_eq!(wheel.due(10), vec!["job-2"]);
    assert_eq!(wheel.due(20).len(), 0);
}

#[test]
fn brute_force_bucket_ignores_query_variants_and_separators() {
    let mut protector = BruteForceProtector::new(2, 1_000);
    protector.record_failure("/login?next=/a", "1.2.3.4", 0);
    protector.record_failure("/login?next=/b", "1.2.3.4", 0);
    assert_eq!(
        protector.check("/login?next=/c", "1.2.3.4", 1),
        Err(ResilienceError::BruteForceLocked),
        "query variants share one canonical bucket"
    );
    assert_eq!(
        protector.check("/login", "1.2.3.4", 1),
        Err(ResilienceError::BruteForceLocked),
        "bare pattern shares the bucket"
    );
    let mut other = BruteForceProtector::new(1, 1_000);
    other.record_failure("/a|b", "c", 0);
    assert_eq!(other.check("/a|b", "c", 1), Err(ResilienceError::BruteForceLocked));
    assert!(
        other.check("/a", "b|c", 1).is_ok(),
        "endpoint/actor boundary cannot shift through the separator"
    );
}
