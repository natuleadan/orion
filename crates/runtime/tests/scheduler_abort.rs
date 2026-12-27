//! Terminal scheduler abort semantics with an injected clock.

use orion_contracts::test_util::SyntheticClock;
use orion_contracts::{BoxFuture, DomainError, DistributedLockPort, ErrorKind};
use orion_runtime::{CronExpr, OverlapPolicy, RuntimeError, Scheduler};

struct Allow;

impl DistributedLockPort for Allow {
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

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("test runtime")
        .block_on(future)
}

#[test]
fn abort_is_terminal_no_ticks_no_catchup_and_distinct_from_shutdown() {
    block_on(async {
        let mut scheduler = Scheduler::new();
        let clock = SyntheticClock::new(120_000);
        let lock = Allow;
        let expr = CronExpr::parse("* * * * *").expect("cron");
        scheduler.abort();
        scheduler.abort();
        assert!(scheduler.is_aborted());
        assert_eq!(scheduler.resume(), Err(RuntimeError::Aborted));
        assert!(!scheduler
            .tick_with_clock("job", &clock, OverlapPolicy::SkipIfRunning, &lock)
            .await
            .expect("tick"));
        assert!(!scheduler
            .schedule_cron("job", &expr, &clock, OverlapPolicy::SkipIfRunning, &lock)
            .await
            .expect("cron"));
        clock.advance_ms(600_000);
        assert!(!scheduler
            .tick_with_clock("job", &clock, OverlapPolicy::AllowConcurrent, &lock)
            .await
            .expect("late tick"), "no catch-up after abort");

        scheduler.shutdown();
        assert!(scheduler.is_aborted(), "shutdown keeps aborted state");
        assert_eq!(scheduler.resume(), Err(RuntimeError::Aborted));

        let mut resumed = Scheduler::new();
        resumed.pause();
        resumed.resume().expect("ordinary resume still works");
        resumed.shutdown();
        assert_eq!(resumed.resume(), Err(RuntimeError::ShutdownTriggered));
    });
}

#[test]
fn runtime_error_conversion_exposes_stable_aborted_and_duplicate_codes() {
    let aborted: DomainError = RuntimeError::Aborted.into();
    assert_eq!(aborted.kind(), ErrorKind::Unavailable);
    assert_eq!(aborted.code(), "RT_ABORTED");
    let duplicate: DomainError = RuntimeError::PluginDuplicate.into();
    assert_eq!(duplicate.kind(), ErrorKind::Conflict);
    assert_eq!(duplicate.code(), "RT_PLUGIN_DUPLICATE");
}
