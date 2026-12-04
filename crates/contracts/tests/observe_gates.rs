//! Observability residual gates: sharded RED, unmatched, sampling, trace, single guard.

use orion_contracts::{
    RED_SHARDS, SampleRate, ShardedRedMetrics, SingleHandleGuard, StatusClass, TraceContext,
    UNMATCHED_TOTAL, UnmatchedCounter,
};

#[test]
fn sharded_red_sums_across_shards() {
    let metrics = ShardedRedMetrics::new();
    assert_eq!(RED_SHARDS, 8, "shard count must stay stable");
    for shard in 0..RED_SHARDS {
        assert_eq!(
            metrics.record_on(shard, 200, 3),
            StatusClass::Success,
            "shard {shard}"
        );
    }
    assert_eq!(
        metrics.record_on(0, 503, 7),
        StatusClass::ServerError,
        "error class"
    );
    let total = metrics.snapshot_total();
    assert_eq!(total.requests, 9, "requests {total:?}");
    assert_eq!(total.errors, 1, "errors {total:?}");
    assert_eq!(total.duration_ms, 31, "duration {total:?}");
}

#[test]
fn unmatched_counter_is_monotonic_and_named() {
    let counter = UnmatchedCounter::new();
    assert_eq!(counter.record(), 1, "first record");
    assert_eq!(counter.record(), 2, "second record");
    assert_eq!(counter.snapshot(), 2, "snapshot");
    assert_eq!(UNMATCHED_TOTAL, "orion_unmatched_total", "metric name");
}

#[test]
fn sample_rate_is_deterministic() {
    let half = SampleRate::new(500_000).expect("valid rate");
    assert!(half.should_sample(0), "zero samples");
    assert!(!half.should_sample(750_000), "above half rejects");
    assert!(SampleRate::new(1_000_001).is_none(), "over max rejects");
    let all = SampleRate::new(SampleRate::MAX).expect("max rate");
    assert!(all.should_sample(999_999), "max samples");
    assert_eq!(half.parts_per_million(), 500_000, "getter");
}

#[test]
fn traceparent_parses_and_rejects() {
    let valid = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let ctx = TraceContext::parse_traceparent(valid).expect("valid header");
    assert_eq!(ctx.trace_id[0], 0x4b, "trace first byte");
    assert_eq!(ctx.span_id[0], 0x00, "span first byte");
    assert_eq!(ctx.span_id[7], 0xb7, "span last byte");
    assert!(TraceContext::parse_traceparent("00-short-01").is_none(), "short");
    assert!(TraceContext::parse_traceparent("ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
        .is_none(), "bad version");
    assert!(TraceContext::parse_traceparent(
        "00-00000000000000000000000000000000-00f067aa0ba902b7-01"
    )
    .is_none(), "zero trace");
}

#[test]
fn single_guard_allows_exactly_one_holder() {
    use std::sync::Arc;

    let guard = SingleHandleGuard::new();
    assert!(guard.try_acquire(), "first acquires");
    assert!(guard.is_held(), "held");
    assert!(!guard.try_acquire(), "second refuses");
    guard.release();
    assert!(!guard.is_held(), "released");
    assert!(guard.try_acquire(), "reacquires");

    let shared = Arc::new(SingleHandleGuard::new());
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let holder = Arc::clone(&shared);
            std::thread::spawn(move || holder.try_acquire())
        })
        .collect();
    let wins = handles
        .into_iter()
        .filter_map(|handle| handle.join().ok())
        .filter(|won| *won)
        .count();
    assert_eq!(wins, 1, "exactly one thread wins, got {wins}");
}
