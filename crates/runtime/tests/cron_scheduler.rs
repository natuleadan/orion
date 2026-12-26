//! Cron validation, scheduler evaluation, deterministic order, and corpus replay.

use std::future::Future;
use std::path::Path;
use std::task::{Context, Poll, Waker};

use orion_contracts::test_util::{SyntheticClock, Xoshiro256StarStar};
use orion_contracts::{BoxFuture, DistributedLockPort, DomainError};
use orion_runtime::cron::{CronReplayOutcome, replay_cron, utc_components};
use orion_runtime::deterministic::{deterministic_job_order, deterministic_order, deterministic_order_from};
use orion_runtime::{CronExpr, OverlapPolicy, RuntimeError, Scheduler};

fn poll<F: Future>(future: F) -> F::Output {
    let mut future = core::pin::pin!(future);
    let waker = Waker::noop();
    let mut context = Context::from_waker(waker);
    match future.as_mut().poll(&mut context) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("scheduler future must be immediately ready"),
    }
}

struct OkLock;
impl DistributedLockPort for OkLock {
    fn try_acquire<'a>(
        &'a self,
        _name: &'a str,
        _ttl_ms: u64,
    ) -> BoxFuture<'a, Result<Option<u64>, DomainError>> {
        Box::pin(async { Ok(Some(7)) })
    }
    fn release<'a>(
        &'a self,
        _name: &'a str,
        _token: u64,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async { Ok(()) })
    }
}

#[test]
fn impossible_dates_are_rejected_in_every_form() {
    let invalid = ["0 0 31 2 *", "0 0 31-31 2 *", "0 0 31,31 2 *", "0 0 */31 2 *", "0 0 */30 2 *"];
    for expr in invalid {
        assert_eq!(
            CronExpr::parse(expr),
            Err(RuntimeError::InvalidCronExpr),
            "{expr} must be rejected"
        );
    }
    assert!(CronExpr::parse("0 0 * 2 *").is_ok());
    assert!(CronExpr::parse("0 0 31 * *").is_ok());
    assert!(CronExpr::parse("0 0 31 2-3 *").is_err());
}

#[test]
fn utc_components_decompose_the_epoch() {
    assert_eq!(utc_components(0), (0, 0, 1, 1, 4));
    assert_eq!(utc_components(120_000), (2, 0, 1, 1, 4));
}

#[test]
fn schedule_cron_evaluates_the_expression_before_ticking() {
    let matching = CronExpr::parse("* * * * *").expect("valid");
    let mut scheduler = Scheduler::new();
    let clock = SyntheticClock::new(120_000);
    let triggered = poll(scheduler.schedule_cron(
        "sync",
        &matching,
        &clock,
        OverlapPolicy::SkipIfRunning,
        &OkLock,
    ))
    .expect("triggered");
    assert!(triggered);

    let non_matching = CronExpr::parse("0 0 * * 0").expect("valid");
    let mut scheduler = Scheduler::new();
    let clock = SyntheticClock::new(120_000);
    let skipped = poll(scheduler.schedule_cron(
        "sync",
        &non_matching,
        &clock,
        OverlapPolicy::SkipIfRunning,
        &OkLock,
    ))
    .expect("skipped");
    assert!(!skipped);
}

#[test]
fn overlap_policy_allows_concurrent_ticks_after_clock_advance() {
    let mut scheduler = Scheduler::new();
    let first = SyntheticClock::new(120_000);
    assert!(poll(scheduler.tick_with_clock(
        "sync",
        &first,
        OverlapPolicy::SkipIfRunning,
        &OkLock,
    ))
    .expect("first tick"));
    let later = SyntheticClock::new(180_000);
    assert!(poll(scheduler.tick_with_clock(
        "sync",
        &later,
        OverlapPolicy::AllowConcurrent,
        &OkLock,
    ))
    .expect("concurrent tick"));
}

#[test]
fn pause_skips_elapsed_ticks_and_resume_does_not_catch_up() {
    let mut scheduler = Scheduler::new();
    let early = SyntheticClock::new(120_000);
    assert!(poll(scheduler.tick_with_clock(
        "sync",
        &early,
        OverlapPolicy::SkipIfRunning,
        &OkLock,
    ))
    .expect("first tick"));
    scheduler.mark_finished("sync");
    scheduler.pause();
    let late = SyntheticClock::new(1_200_000);
    assert!(!poll(scheduler.tick_with_clock(
        "sync",
        &late,
        OverlapPolicy::SkipIfRunning,
        &OkLock,
    ))
    .expect("paused tick skipped"));
    scheduler.resume().expect("resume");
    assert!(poll(scheduler.tick_with_clock(
        "sync",
        &late,
        OverlapPolicy::SkipIfRunning,
        &OkLock,
    ))
    .expect("one tick in slot 20"));
    assert!(!poll(scheduler.tick_with_clock(
        "sync",
        &late,
        OverlapPolicy::SkipIfRunning,
        &OkLock,
    ))
    .expect("no catch-up storm"));
}

#[test]
fn corpus_replay_classifies_each_seed() {
    let corpus = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/cron");
    let cases = [
        ("seed_01_feb31.txt", CronReplayOutcome::Impossible),
        ("seed_02_div0.txt", CronReplayOutcome::OutOfRange),
        ("seed_03_valid.txt", CronReplayOutcome::Parsed),
        ("seed_04_oob.txt", CronReplayOutcome::OutOfRange),
    ];
    for (name, expected) in cases {
        let bytes = std::fs::read(corpus.join(name)).expect("seed");
        let replay = replay_cron(&bytes).expect("utf-8 seed");
        assert_eq!(replay.outcome, expected, "{name}");
    }
    assert_eq!(replay_cron(&[0xff]), None);
}

#[test]
fn deterministic_order_has_a_frozen_golden_and_uses_ports() {
    assert_eq!(deterministic_order(0x5eed_1234, 7, 3), vec![0, 1, 2]);
    assert_eq!(
        deterministic_job_order(0x5eed_1234, 7, &["a", "b", "c"]),
        vec!["a", "b", "c"]
    );
    let clock = SyntheticClock::new(120_000);
    let mut entropy = Xoshiro256StarStar::from_seed(1);
    let order = deterministic_order_from(&clock, &mut entropy, 7, &["a", "b", "c"]);
    assert_eq!(order.len(), 3);
}

#[test]
fn two_schedulers_sharing_single_node_lock_exclude_until_mark_finished_with_lock() {
    use orion_runtime::SingleNodeLock;

    let lock = SingleNodeLock::new();
    let mut node_a = Scheduler::new();
    let mut node_b = Scheduler::new();

    let clock_1 = SyntheticClock::new(120_000);
    assert!(
        poll(node_a.tick_with_clock("nightly", &clock_1, OverlapPolicy::SkipIfRunning, &lock))
            .expect("node a tick 1")
    );
    let clock_2 = SyntheticClock::new(180_000);
    assert!(
        !poll(node_b.tick_with_clock("nightly", &clock_2, OverlapPolicy::SkipIfRunning, &lock))
            .expect("node b excluded while node a holds distributed lock"),
        "second scheduler must be blocked across slots while first holds lock"
    );

    poll(node_a.mark_finished_with_lock("nightly", &lock)).expect("release distributed lock");

    let clock_3 = SyntheticClock::new(240_000);
    assert!(
        poll(node_b.tick_with_clock("nightly", &clock_3, OverlapPolicy::SkipIfRunning, &lock))
            .expect("node b acquires after mark_finished_with_lock")
    );
}

#[test]
fn cache_set_sync_purges_expired_entries_and_updates_without_evicting_neighbors() {
    use core::sync::atomic::{AtomicU64, Ordering};
    use orion_contracts::Timestamp;
    use orion_runtime::InMemoryCacheStore;

    #[derive(Debug)]
    struct MutableClock(std::sync::Arc<AtomicU64>);

    impl orion_contracts::Clock for MutableClock {
        fn now(&self) -> Timestamp {
            Timestamp::from_unix_millis(i64::try_from(self.0.load(Ordering::SeqCst)).unwrap_or(0))
        }
        fn now_millis(&self) -> i64 {
            i64::try_from(self.0.load(Ordering::SeqCst)).unwrap_or(0)
        }
    }

    let now = std::sync::Arc::new(AtomicU64::new(1_000));
    let dyn_clock: std::sync::Arc<dyn orion_contracts::Clock + Send + Sync> =
        std::sync::Arc::new(MutableClock(std::sync::Arc::clone(&now)));
    let store = InMemoryCacheStore::with_clock(dyn_clock, 2);
    store.set_sync("expired", b"old", 50).expect("set expired");
    store.set_sync("live", b"v1", 5_000).expect("set live");

    now.store(1_200, Ordering::SeqCst);
    store.set_sync("fresh", b"v2", 5_000).expect("set fresh");
    assert_eq!(store.get_sync("live").expect("live survived"), Some(b"v1".to_vec()));
    assert_eq!(store.get_sync("fresh").expect("fresh inserted"), Some(b"v2".to_vec()));

    store.set_sync("live", b"v1-updated", 5_000).expect("update live");
    assert_eq!(store.get_sync("live").expect("updated"), Some(b"v1-updated".to_vec()));
    assert_eq!(store.get_sync("fresh").expect("neighbor kept"), Some(b"v2".to_vec()));
}
