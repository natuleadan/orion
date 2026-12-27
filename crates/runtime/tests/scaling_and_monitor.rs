//! Scaling and concurrency invariants for sharded cache and worker pools.

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};

use orion_contracts::{Clock, Timestamp};
use orion_runtime::{InMemoryCacheStore, ParallelExecutor};

#[derive(Debug)]
struct StaticTestClock(AtomicI64);

impl Clock for StaticTestClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_unix_millis(self.0.load(Ordering::Relaxed))
    }
}

#[test]
fn sharded_cache_sustains_eviction_and_concurrent_reads() {
    let clock = Arc::new(StaticTestClock(AtomicI64::new(1_000)));
    let cache = Arc::new(InMemoryCacheStore::with_clock(clock, 512));

    // Insert 4,096 keys into a 512-entry sharded cache (8x capacity churn).
    for i in 0..4_096_usize {
        let key = format!("tenant:a:item:{i}");
        cache.set_sync(&key, b"payload", 60_000).expect("set succeeds");
    }

    // Concurrent read-heavy pass should run lock-free across shards under RwLock::read.
    let hits = Arc::new(AtomicUsize::new(0));
    std::thread::scope(|scope| {
        for _ in 0..4 {
            let cache = Arc::clone(&cache);
            let hits = Arc::clone(&hits);
            scope.spawn(move || {
                for i in 3_900..4_096_usize {
                    let key = format!("tenant:a:item:{i}");
                    if cache.get_sync(&key).expect("get succeeds").is_some() {
                        hits.fetch_add(1, Ordering::Relaxed);
                    }
                }
            });
        }
    });
    assert!(hits.load(Ordering::Relaxed) > 0, "recent entries remain cached");

    let cleared = cache.remove_by_prefix_sync("tenant:a:").expect("prefix clear");
    assert!(cleared > 0);
}

#[test]
fn parallel_executor_preserves_order_across_many_items_with_bounded_workers() {
    let exec = ParallelExecutor::new(4);
    let items: Vec<usize> = (0..256).collect();
    let out = exec.map_bounded(items, |x| x * 3 + 7);
    assert_eq!(out.len(), 256);
    for (idx, val) in out.iter().enumerate() {
        assert_eq!(*val, idx * 3 + 7);
    }
}
