//! Exhaustive short-sequence state-machine checks for resilience primitives.

use std::sync::Arc;

use orion_resilience::{AtomicBloomFilter, ConcurrentQuota, ResilienceError, ShardedSingleFlight};

#[derive(Clone, Copy)]
enum QuotaOp {
    AcquireOne,
    AcquireTwo,
    DropOldest,
    DropNewest,
}

const QUOTA_OPS: [QuotaOp; 4] = [
    QuotaOp::AcquireOne,
    QuotaOp::AcquireTwo,
    QuotaOp::DropOldest,
    QuotaOp::DropNewest,
];

#[test]
fn exhaustive_short_sequences_preserve_concurrent_quota_invariants() {
    // Enumerate every length-4 operation sequence (4^4 = 256) against a pure
    // reference model to verify zero capacity leaks or over-admission.
    let limit = 3_usize;
    let mut seq = [0_usize; 4];
    loop {
        let quota = ConcurrentQuota::new(limit);
        let mut held = Vec::new();
        let mut model_used = 0_usize;

        for &idx in &seq {
            match QUOTA_OPS[idx] {
                QuotaOp::AcquireOne => {
                    let res = quota.try_acquire(1);
                    if model_used < limit {
                        held.push(res.expect("model expects admission"));
                        model_used += 1;
                    } else {
                        assert_eq!(res.unwrap_err(), ResilienceError::RateLimited);
                    }
                }
                QuotaOp::AcquireTwo => {
                    let res = quota.try_acquire(2);
                    if model_used + 2 <= limit {
                        held.push(res.expect("model expects admission"));
                        model_used += 2;
                    } else {
                        assert_eq!(res.unwrap_err(), ResilienceError::RateLimited);
                    }
                }
                QuotaOp::DropOldest => {
                    if !held.is_empty() {
                        let lease = held.remove(0);
                        model_used -= lease.units();
                        drop(lease);
                    }
                }
                QuotaOp::DropNewest => {
                    if let Some(lease) = held.pop() {
                        model_used -= lease.units();
                        drop(lease);
                    }
                }
            }
            assert_eq!(quota.in_flight(), model_used);
            assert_eq!(quota.available(), limit - model_used);
        }
        drop(held);
        assert_eq!(quota.in_flight(), 0, "dropping all leases must return to 0");

        let mut pos = seq.len();
        while pos > 0 {
            pos -= 1;
            seq[pos] += 1;
            if seq[pos] < QUOTA_OPS.len() {
                break;
            }
            seq[pos] = 0;
            if pos == 0 {
                return;
            }
        }
    }
}

#[test]
fn sharded_single_flight_and_atomic_bloom_operate_concurrently() {
    let flight = Arc::new(ShardedSingleFlight::<String, usize, &'static str>::new());
    let bloom = Arc::new(AtomicBloomFilter::new(4096));

    std::thread::scope(|scope| {
        for worker in 0..8_usize {
            let flight = Arc::clone(&flight);
            let bloom = Arc::clone(&bloom);
            scope.spawn(move || {
                for key_id in 0..32_usize {
                    let key = format!("shard-key-{key_id}");
                    bloom.insert(key.as_bytes());
                    let val = flight
                        .do_call(key.clone(), || Ok(key_id * 10 + 1))
                        .expect("flight succeeds");
                    assert_eq!(val, key_id * 10 + 1);
                    assert!(bloom.contains(key.as_bytes()), "worker {worker} must see inserted key");
                }
            });
        }
    });
}
