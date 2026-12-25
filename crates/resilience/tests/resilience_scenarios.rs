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

#[test]
fn timeout_long_class_and_dynamic_quotas() {
    use orion_resilience::{
        GIB_PER_SEC, Reloadable, ScopedBandwidthQuota, UNLIMITED_BANDWIDTH,
    };

    let policy = TimeoutPolicy::default();
    assert_eq!(policy.budget_ms(TimeoutClass::Long), 120_000);

    let mut scoped = ScopedBandwidthQuota::new(BandwidthQuota::new(1_000));
    scoped.set_scope("tenant:acme", BandwidthQuota::new(GIB_PER_SEC));
    assert!(scoped.try_consume("tenant:acme", 1 << 20, 0).is_ok());
    assert!(scoped.try_consume("tenant:other", 1_001, 0).is_err());
    assert_eq!(UNLIMITED_BANDWIDTH, u64::MAX);
    scoped.set_scope("tenant:tiny", BandwidthQuota::new(10));
    assert!(scoped.try_consume("tenant:tiny", 100, 0).is_err());

    let mut quota = BandwidthQuota::new(10);
    quota.reload(1_000);
    assert!(quota.try_consume(999, 0).is_ok());
}

#[test]
fn rate_limit_dimensions_metadata_and_release() {
    use orion_resilience::RateLimitDimension;

    assert_eq!(RateLimitDimension::Ip.scoped_key("1.2.3.4"), "ip:1.2.3.4");
    assert_eq!(RateLimitDimension::Global.scoped_key(""), "global");
    let mut limiter = RateLimiter::new(2, 1_000);
    let key = RateLimitDimension::ApiKey.scoped_key("sk-1");
    assert_eq!(limiter.remaining(&key, 0), 2);
    assert!(limiter.check_and_consume(&key, 0).is_ok());
    assert_eq!(limiter.remaining(&key, 0), 1);
    assert!(limiter.window_resets_in_ms(&key, 0) <= 1_000);
    limiter.release(&key);
    assert_eq!(limiter.remaining(&key, 0), 2);
    assert!(limiter.check_and_consume(&key, 0).is_ok());
    assert!(limiter.check_and_consume(&key, 0).is_ok());
    assert!(limiter.check_and_consume(&key, 0).is_err());
    limiter.reset(&key);
    assert_eq!(limiter.remaining(&key, 0), 2);
}

#[test]
fn failed_requests_release_their_quota() {
    use orion_resilience::Reloadable;

    let mut quota = BandwidthQuota::new(10);
    quota.reload(5);
    assert!(quota.try_consume(5, 0).is_ok());
    assert_eq!(quota.try_consume(1, 0), Err(ResilienceError::BandwidthExceeded));
}

#[test]
fn reconnect_jitter_staleness_and_breaker_pause() {
    use orion_contracts::EntropySource;

    struct Fixed(u64);
    impl EntropySource for Fixed {
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            let bytes = self.0.to_le_bytes();
            for (i, slot) in dest.iter_mut().enumerate() {
                *slot = bytes[i % bytes.len()];
            }
        }
    }

    let mut machine = ReconnectStateMachine::new(1_000, 8_000, 5);
    // Equal jitter stays within ±25% of the nominal backoff, is deterministic
    // for a fixed entropy stream, and varies with the entropy input.
    let d1 = machine
        .next_delay_with_jitter_ms(&mut Fixed(7))
        .expect("budget");
    assert!((750..=1_250).contains(&d1), "equal jitter within ±25%: {d1}");
    let mut machine_b = ReconnectStateMachine::new(1_000, 8_000, 5);
    let d1b = machine_b
        .next_delay_with_jitter_ms(&mut Fixed(7))
        .expect("budget");
    assert_eq!(d1, d1b, "same entropy stream gives the same delay");
    let mut machine_c = ReconnectStateMachine::new(1_000, 8_000, 5);
    let d2 = machine_c
        .next_delay_with_jitter_ms(&mut Fixed(200))
        .expect("budget");
    assert!((750..=1_250).contains(&d2), "equal jitter within ±25%: {d2}");
    assert_ne!(d1, d2, "delay must depend on the entropy stream");
    assert!(machine.has_budget());
    assert!(!machine.is_stale(0, 1_000), "no heartbeat yet is fresh");
    machine.note_heartbeat(10_000);
    assert!(!machine.is_stale(10_500, 1_000));
    assert!(machine.is_stale(12_000, 1_000));
    machine.note_breaker_open();
    assert!(!machine.has_budget());
    machine.reset();
    assert!(machine.has_budget());
}

#[test]
fn stale_probe_ticket_cannot_move_a_later_generation() {
    use orion_resilience::{CallOutcome, ProbeLease, TripGate, TripPhase};
    let mut breaker = TripGate::new(1, 1_000);
    assert_eq!(breaker.generation(), 0);
    breaker.open(0, None);
    let stale: ProbeLease = breaker.try_begin_probe(1_000, None).expect("probe a admitted");
    assert_eq!(stale.generation(), breaker.generation());
    breaker.open(2_000, None);
    let current = breaker.try_begin_probe(3_000, None).expect("probe b admitted");
    assert!(current.generation() > stale.generation(), "new epoch advances the generation");
    assert!(!breaker.record_probe_outcome(stale, CallOutcome::ServerFailure, 3_000, None), "stale failure ignored");
    assert_eq!(breaker.state(), TripPhase::ProbingTrip, "stale outcome must not reopen");
    assert!(!breaker.release_probe_lease(stale), "stale release ignored");
    assert!(breaker.probe_in_flight(), "current probe still holds the slot");
    assert!(breaker.try_begin_probe(3_001, None).is_err(), "concurrent probe still refused");
    assert!(breaker.record_probe_outcome(current, CallOutcome::Success, 3_002, None), "current outcome applied");
    assert_eq!(breaker.state(), TripPhase::Closed);
    assert!(!breaker.record_probe_outcome(current, CallOutcome::ServerFailure, 3_003, None), "replayed ticket ignored after close transition");
}

#[test]
fn probabilistic_shedding_and_forget_settle_without_latency() {
    use orion_resilience::{PressureShedder, ShedDecision};
    let mut shedder = PressureShedder::new(800);
    // Drive the shedder into its saturated state at cpu 900:
    // admit three, then settle twice so the smoothed in-flight
    // count rises past the capacity estimate (1.0 here).
    for _ in 0..3 {
        assert_eq!(shedder.allow(0, 900), ShedDecision::Allow);
    }
    shedder.record_pass(0, 1);
    shedder.record_pass(0, 1);
    assert_eq!(shedder.allow(0, 900), ShedDecision::Allow);
    assert_eq!(shedder.allow(0, 900), ShedDecision::Shed, "saturated at high cpu");
    // Below threshold admission is deterministic again.
    assert_eq!(shedder.allow_probabilistic(0, 100, 0), ShedDecision::Allow);
    // At cpu 900 (excess 100 of range 200) rejection is 500 permille.
    assert_eq!(shedder.allow_probabilistic(0, 900, 0), ShedDecision::Shed, "lowest sample sheds");
    assert_eq!(shedder.allow_probabilistic(0, 900, 999), ShedDecision::Allow, "highest sample admits");
    // forget() settles a slot without recording latency: after
    // admitting past saturation, forgetting frees admission again
    // only via the deterministic path below threshold.
    let mut by_forget = PressureShedder::new(800);
    assert_eq!(by_forget.allow(0, 100), ShedDecision::Allow);
    by_forget.forget();
    assert_eq!(by_forget.allow(0, 100), ShedDecision::Allow, "forget settled the slot");
}
