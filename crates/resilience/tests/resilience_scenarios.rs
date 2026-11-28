//! Scenario, adversarial, and deterministic property tests for `orion-resilience`.

use orion_contracts::test_util::Xoshiro256StarStar;
use orion_resilience::{
    BandwidthQuota, Bulkhead, CallOutcome, TripGate, IdempotencyGuard, LoadShedder,
    RateLimiter, ReconnectStateMachine, ResilienceError, RetryPolicy, StreamMemoryBudget,
    TimeoutClass, TimeoutPolicy, with_fallback,
};

#[test]
fn bulkhead_load_shedder_timeout_retry_and_fallback() {
    let bulkhead = Bulkhead::new(2);
    let p1 = bulkhead.try_acquire().expect("slot 1");
    let p2 = bulkhead.try_acquire().expect("slot 2");
    assert_eq!(bulkhead.active(), 2);
    assert_eq!(bulkhead.try_acquire().unwrap_err(), ResilienceError::BulkheadFull);
    drop(p1);
    assert_eq!(bulkhead.active(), 1);
    let _p3 = bulkhead.try_acquire().expect("slot freed");
    drop(p2);

    let shedder = LoadShedder::new(10);
    assert!(shedder.admit(9).is_ok());
    assert_eq!(shedder.admit(10), Err(ResilienceError::BulkheadFull));

    let timeouts = TimeoutPolicy::default();
    assert_eq!(timeouts.budget_ms(TimeoutClass::Fast), 500);
    assert_eq!(timeouts.budget_ms(TimeoutClass::Standard), 5_000);
    assert_eq!(timeouts.budget_ms(TimeoutClass::Batch), 30_000);
    assert_eq!(timeouts.budget_ms(TimeoutClass::CustomMs(1_234)), 1_234);

    let retry = RetryPolicy::new(3, 100, 350);
    assert_eq!(retry.delay_for_attempt(0), Some(100));
    assert_eq!(retry.delay_for_attempt(1), Some(200));
    assert_eq!(retry.delay_for_attempt(2), Some(350));
    assert_eq!(retry.delay_for_attempt(3), None);

    let recovered = with_fallback(
        || Err::<u32, ResilienceError>(ResilienceError::GateLatched),
        |_| Ok(42),
    )
    .expect("fallback");
    assert_eq!(recovered, 42);
}

#[test]
fn breaker_quotas_idempotency_and_reconnect() {
    let mut breaker = TripGate::new(2, 1_000);
    breaker.record_outcome(CallOutcome::ClientError, 10, None);
    breaker.record_outcome(CallOutcome::ClientError, 20, None);
    assert!(breaker.allow(25, None).is_ok());

    breaker.record_outcome(CallOutcome::ServerFailure, 30, None);
    breaker.record_outcome(CallOutcome::ServerFailure, 40, None);
    assert_eq!(breaker.allow(50, None), Err(ResilienceError::GateLatched));

    let mut bw = BandwidthQuota::new(1_024);
    bw.try_consume(1_024, 100).expect("within window");
    assert_eq!(bw.try_consume(1, 100), Err(ResilienceError::BandwidthExceeded));
    bw.set_bytes_per_sec(2_048);
    bw.try_consume(512, 100).expect("dynamic upgrade");

    let mut mem = StreamMemoryBudget::new(4_096);
    mem.try_reserve(2_048).expect("reserve");
    assert_eq!(mem.try_reserve(2_049), Err(ResilienceError::MemoryBudgetExceeded));
    mem.release(2_048);
    assert_eq!(mem.in_use(), 0);

    let mut idem = IdempotencyGuard::new(5_000);
    let fp_a = [0xaa_u8; 32];
    let fp_b = [0xbb_u8; 32];
    assert_eq!(idem.acquire("k1", fp_a, 100).expect("start"), None);
    assert_eq!(idem.acquire("k1", fp_a, 150), Err(ResilienceError::IdempotencyInFlight));
    assert_eq!(idem.acquire("k1", fp_b, 150), Err(ResilienceError::IdempotencyConflict));

    let mut reconnect = ReconnectStateMachine::new(100, 1_000, 5);
    let d1 = reconnect.next_delay_ms().expect("d1");
    let d2 = reconnect.next_delay_ms().expect("d2");
    assert!(d1 <= 1_000 && d2 <= 1_000);
    reconnect.reset();
    assert_eq!(reconnect.next_delay_ms(), Some(100));
}

#[test]
fn resilience_property_1000_cases_rate_limiter_and_bulkhead_invariant() {
    let mut rng = Xoshiro256StarStar::from_env_or_default(0xAE51_0001);
    let mut limiter = RateLimiter::new(5, 1_000);
    let bulkhead = Bulkhead::new(4);
    let mut now = 1_000_u64;
    for _ in 0..1_000 {
        let step = rng.gen_u64_below(400);
        now += step;
        let _ = limiter.check_and_consume("actor-1", now);
        let permit = bulkhead.try_acquire().expect("single thread slot");
        assert_eq!(bulkhead.active(), 1);
        drop(permit);
        assert_eq!(bulkhead.active(), 0);
    }
}
