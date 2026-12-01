//! Deterministic offline property tests for resilience invariants.

use orion_contracts::EntropySource;
use orion_contracts::test_util::Xoshiro256StarStar;
use orion_resilience::{
    BatchExecutor, BandwidthQuota, IdempotencyGuard, IdempotencyKey, RateLimiter,
    ReconnectStateMachine, ResilienceError, StreamMemoryBudget, DeadlineWheel,
};

fn next_u64(rng: &mut Xoshiro256StarStar) -> u64 {
    let mut bytes = [0_u8; 8];
    rng.fill_bytes(&mut bytes);
    u64::from_le_bytes(bytes)
}

fn bounded(rng: &mut Xoshiro256StarStar, low: u64, high: u64) -> u64 {
    low + next_u64(rng) % (high - low + 1)
}

#[test]
fn bandwidth_quota_never_exceeds_its_window() {
    let mut rng = Xoshiro256StarStar::from_seed(0x5eed_c0de);
    for case in 0..1_000_u64 {
        let limit = bounded(&mut rng, 1, 1_000);
        let bytes = bounded(&mut rng, 0, 2_000);
        let mut quota = BandwidthQuota::new(limit);
        let result = quota.try_consume(bytes, case * 1_000);
        assert_eq!(result.is_ok(), bytes <= limit, "case {case}");
    }
}

#[test]
fn memory_budget_is_never_exceeded_including_u64_boundary() {
    let mut rng = Xoshiro256StarStar::from_seed(0x5eed_b17e);
    for case in 0..1_000_u64 {
        let max = bounded(&mut rng, 1, 1_000);
        let reserve = bounded(&mut rng, 0, 2_000);
        let mut budget = StreamMemoryBudget::new(max);
        let accepted = budget.try_reserve(reserve).is_ok();
        assert_eq!(accepted, reserve <= max, "case {case}");
        assert!(budget.in_use() <= max);
    }
    let mut boundary = StreamMemoryBudget::new(u64::MAX);
    assert!(boundary.try_reserve(u64::MAX).is_ok());
    assert_eq!(boundary.try_reserve(1), Err(ResilienceError::MemoryBudgetExceeded));
}

#[test]
fn rate_limiter_grants_exactly_the_configured_window() {
    let mut rng = Xoshiro256StarStar::from_seed(0x5eed_1a7e);
    for case in 0..1_000_u64 {
        let limit = u32::try_from(bounded(&mut rng, 1, 64)).unwrap_or(1);
        let window = bounded(&mut rng, u64::from(limit) + 10, 1_000);
        let mut limiter = RateLimiter::new(limit, window);
        let mut granted = 0_u32;
        for step in 0..limit + 5 {
            if limiter.check_and_consume("key", case * 10_000 + u64::from(step)).is_ok() {
                granted += 1;
            }
        }
        assert_eq!(granted, limit, "case {case}");
        assert_eq!(
            limiter.check_and_consume("key", case * 10_000 + u64::from(limit + 5)),
            Err(ResilienceError::RateLimited)
        );
    }
}

#[test]
fn reconnect_backoff_is_monotonic_and_capped() {
    let mut rng = Xoshiro256StarStar::from_seed(0x5eed_9eed);
    for case in 0..1_000_u64 {
        let base = bounded(&mut rng, 1, 100);
        let cap = bounded(&mut rng, 100, 10_000);
        let attempts = u32::try_from(bounded(&mut rng, 1, 20)).unwrap_or(1);
        let mut state = ReconnectStateMachine::new(base, cap, attempts);
        let mut previous = 0_u64;
        for _ in 0..attempts {
            let delay = state.next_delay_ms().expect("budget");
            assert!(delay >= previous && delay <= cap, "case {case}");
            previous = delay;
        }
        assert_eq!(state.next_delay_ms(), None);
        state.reset();
        assert!(state.has_budget());
    }
}

#[test]
fn timing_wheel_has_no_aliasing() {
    let mut rng = Xoshiro256StarStar::from_seed(0x5eed_1a4e);
    let mut wheel = DeadlineWheel::new();
    for index in 0..1_000_u64 {
        assert!(wheel.schedule(bounded(&mut rng, 0, 500), &format!("job-{index}")));
    }
    let mut seen = std::collections::BTreeSet::new();
    for now in 0..=500_u64 {
        for id in wheel.due(now) {
            assert!(seen.insert(id.clone()), "duplicate delivery: {id}");
        }
    }
    assert_eq!(seen.len(), 1_000);
}

#[test]
fn batch_partition_is_complete_and_bounded() {
    let mut rng = Xoshiro256StarStar::from_seed(0x5eed_ba7c);
    for case in 0..1_000_u64 {
        let max = usize::try_from(bounded(&mut rng, 1, 64)).unwrap_or(1);
        let executor = BatchExecutor::try_new(max).expect("positive batch");
        let len = usize::try_from(bounded(&mut rng, 0, 1_000)).unwrap_or(0);
        let mut offset = 0_usize;
        while offset < len {
            let chunk = executor.chunk_len(len - offset);
            assert!((1..=max).contains(&chunk), "case {case}");
            offset += chunk;
        }
        assert_eq!(offset, len, "case {case}");
    }
    assert_eq!(
        BatchExecutor::try_new(0),
        Err(ResilienceError::InvalidBatchSize)
    );
}

#[test]
fn idempotency_states_are_deterministic_and_injective() {
    let mut rng = Xoshiro256StarStar::from_seed(0x5eed_1d3d);
    let left = IdempotencyKey::new("POST", "/orders", "a|b", "c", [1_u8; 32]);
    let right = IdempotencyKey::new("POST", "/orders", "a", "b|c", [1_u8; 32]);
    assert_ne!(left.canonical(), right.canonical(), "length prefixes must prevent collisions");

    for case in 0..1_000_u64 {
        let fingerprint = [u8::try_from(bounded(&mut rng, 0, 255)).unwrap_or(0); 32];
        let mut guard = IdempotencyGuard::new(1_000);
        let key = IdempotencyKey::new("POST", "/orders", "tenant", "subject", fingerprint);
        assert!(guard.acquire_key(&key, fingerprint, 0).is_ok());
        assert_eq!(
            guard.acquire_key(&key, fingerprint, 1),
            Err(ResilienceError::IdempotencyInFlight)
        );
        assert_eq!(
            guard.acquire_key(&key, [fingerprint[0].wrapping_add(1); 32], 1),
            Err(ResilienceError::IdempotencyConflict)
        );
        guard.complete(&key.canonical(), fingerprint, vec![case.to_le_bytes()[0]], 2);
        assert_eq!(
            guard.acquire_key(&key, fingerprint, 3),
            Ok(Some(vec![case.to_le_bytes()[0]]))
        );
    }
}
