//! Interval adapter: arming, single firing per period, no catch-up bursts.

#![cfg(feature = "scheduler")]

use orion_contracts::test_util::SyntheticClock;
use orion_contracts::{BoxFuture, DistributedLockPort, DomainError};
use orion_runtime::{IntervalJob, OverlapPolicy, Scheduler};

fn run<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(future)
}

struct AllowLock;

impl DistributedLockPort for AllowLock {
    fn try_acquire<'a>(
        &'a self,
        _name: &'a str,
        _ttl: u64,
    ) -> BoxFuture<'a, Result<Option<u64>, DomainError>> {
        Box::pin(async { Ok(Some(7)) })
    }

    fn release<'a>(&'a self, _name: &'a str, _token: u64) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async { Ok(()) })
    }
}

#[test]
fn first_tick_arms_and_each_period_fires_once() {
    run(async {
        let mut job = IntervalJob::new("cleanup", 1_000);
        let mut scheduler = Scheduler::new();
        let lock = AllowLock;

        assert_eq!(job.next_due_ms(), None);
        let armed = job
            .tick(&mut scheduler, &SyntheticClock::new(0), OverlapPolicy::SkipIfRunning, &lock)
            .await
            .expect("arm tick");
        assert!(!armed, "first tick only arms the job");
        assert_eq!(job.next_due_ms(), Some(1_000));

        let early = job
            .tick(&mut scheduler, &SyntheticClock::new(999), OverlapPolicy::SkipIfRunning, &lock)
            .await
            .expect("early tick");
        assert!(!early, "not due before the period elapses");

        let due = job
            .tick(&mut scheduler, &SyntheticClock::new(1_000), OverlapPolicy::SkipIfRunning, &lock)
            .await
            .expect("due tick");
        assert!(due, "fires exactly at the period boundary");
        scheduler.mark_finished("cleanup");

        let again = job
            .tick(&mut scheduler, &SyntheticClock::new(1_000), OverlapPolicy::SkipIfRunning, &lock)
            .await
            .expect("repeat tick");
        assert!(!again, "same instant does not fire twice");
        assert_eq!(job.next_due_ms(), Some(2_000));
    });
}

#[test]
fn long_jump_fires_once_without_catch_up_burst() {
    run(async {
        let mut job = IntervalJob::new("report", 1_000);
        let mut scheduler = Scheduler::new();
        let lock = AllowLock;

        job.tick(&mut scheduler, &SyntheticClock::new(0), OverlapPolicy::SkipIfRunning, &lock)
            .await
            .expect("arm tick");
        let late = job
            .tick(
                &mut scheduler,
                &SyntheticClock::new(60_000),
                OverlapPolicy::SkipIfRunning,
                &lock,
            )
            .await
            .expect("late tick");
        assert!(late, "one firing after a long jump");
        assert_eq!(job.next_due_ms(), Some(61_000), "next due recomputed from now");
        scheduler.mark_finished("report");

        let immediate = job
            .tick(
                &mut scheduler,
                &SyntheticClock::new(60_000),
                OverlapPolicy::SkipIfRunning,
                &lock,
            )
            .await
            .expect("immediate tick");
        assert!(!immediate, "missed periods are skipped, never replayed");
    });
}

#[test]
fn overlap_skip_blocks_until_marked_finished() {
    run(async {
        let mut job = IntervalJob::new("sync", 1_000);
        let mut scheduler = Scheduler::new();
        let lock = AllowLock;

        job.tick(&mut scheduler, &SyntheticClock::new(0), OverlapPolicy::SkipIfRunning, &lock)
            .await
            .expect("arm tick");
        let first = job
            .tick(&mut scheduler, &SyntheticClock::new(1_000), OverlapPolicy::SkipIfRunning, &lock)
            .await
            .expect("first due tick");
        assert!(first);

        let blocked = job
            .tick(&mut scheduler, &SyntheticClock::new(2_000), OverlapPolicy::SkipIfRunning, &lock)
            .await
            .expect("overlapping tick");
        assert!(!blocked, "running job is skipped under SkipIfRunning");

        scheduler.mark_finished("sync");
        let after = job
            .tick(&mut scheduler, &SyntheticClock::new(3_000), OverlapPolicy::SkipIfRunning, &lock)
            .await
            .expect("tick after finish");
        assert!(after, "fires again once the previous run finished");
    });
}

#[test]
fn zero_period_clamps_to_one_millisecond() {
    let job = IntervalJob::new("tight", 0);
    assert_eq!(job.period_ms(), 1);
    assert_eq!(job.name(), "tight");
}
