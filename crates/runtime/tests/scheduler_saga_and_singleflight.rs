#![allow(missing_docs, reason = "integration test")]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};

use orion_contracts::{BoxFuture, Clock, DistributedLockPort, DomainError, Timestamp};
use orion_runtime::{
    IntervalJob, OverlapPolicy, RuntimeError, Saga, SagaError, SagaStep, Scheduler, SingleFlight,
};

struct StubEpochClock(i64);
impl Clock for StubEpochClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_unix_millis(self.0)
    }
}

struct AlwaysLock;
impl DistributedLockPort for AlwaysLock {
    fn try_acquire<'a>(
        &'a self,
        _key: &'a str,
        _ttl_ms: u64,
    ) -> BoxFuture<'a, Result<Option<u64>, DomainError>> {
        Box::pin(async { Ok(Some(1)) })
    }

    fn release<'a>(
        &'a self,
        _key: &'a str,
        _token: u64,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async { Ok(()) })
    }
}

#[tokio::test]
async fn scheduler_pause_resume_skips_elapsed_ticks_and_shutdown_blocks_resume() {
    let mut sched = Scheduler::new();
    let mut job = IntervalJob::new("sync", 10);
    let lock = AlwaysLock;

    assert_eq!(
        job.tick(&mut sched, &StubEpochClock(0), OverlapPolicy::SkipIfRunning, &lock).await,
        Ok(false)
    );
    assert_eq!(
        job.tick(&mut sched, &StubEpochClock(10), OverlapPolicy::SkipIfRunning, &lock).await,
        Ok(true)
    );
    sched.mark_finished("sync");

    sched.pause();
    assert_eq!(
        job.tick(&mut sched, &StubEpochClock(20), OverlapPolicy::SkipIfRunning, &lock).await,
        Ok(false)
    );
    assert_eq!(
        job.tick(&mut sched, &StubEpochClock(30), OverlapPolicy::SkipIfRunning, &lock).await,
        Ok(false)
    );

    sched.resume().expect("resume before shutdown");
    assert_eq!(
        job.tick(&mut sched, &StubEpochClock(40), OverlapPolicy::SkipIfRunning, &lock).await,
        Ok(true)
    );
    sched.mark_finished("sync");
    assert_eq!(
        job.tick(&mut sched, &StubEpochClock(45), OverlapPolicy::SkipIfRunning, &lock).await,
        Ok(false)
    );

    sched.shutdown();
    assert_eq!(sched.resume(), Err(RuntimeError::ShutdownTriggered));
    assert_eq!(
        job.tick(&mut sched, &StubEpochClock(100), OverlapPolicy::SkipIfRunning, &lock).await,
        Ok(false)
    );
}

#[tokio::test]
async fn saga_compensates_completed_steps_in_reverse_order_on_failure() {
    let log = Arc::new(Mutex::new(Vec::<&'static str>::new()));
    let l1 = Arc::clone(&log);
    let l2 = Arc::clone(&log);
    let l1c = Arc::clone(&log);
    let l2c = Arc::clone(&log);

    let saga = Saga::new()
        .step(
            SagaStep::new("step-1", move || {
                let l = Arc::clone(&l1);
                Box::pin(async move {
                    l.lock().expect("lock").push("run-1");
                    Ok(())
                })
            })
            .compensating(move || {
                let l = Arc::clone(&l1c);
                Box::pin(async move {
                    l.lock().expect("lock").push("comp-1");
                    Ok(())
                })
            }),
        )
        .step(
            SagaStep::new("step-2", move || {
                let l = Arc::clone(&l2);
                Box::pin(async move {
                    l.lock().expect("lock").push("run-2");
                    Ok(())
                })
            })
            .compensating(move || {
                let l = Arc::clone(&l2c);
                Box::pin(async move {
                    l.lock().expect("lock").push("comp-2");
                    Ok(())
                })
            }),
        )
        .step(SagaStep::new("step-3", || {
            Box::pin(async { Err(RuntimeError::QueueFull) })
        }));

    let err = saga.run().await.expect_err("saga must fail on step 3");
    assert!(matches!(err, SagaError::StepFailed { step: "step-3", .. }));
    let events = log.lock().expect("lock").clone();
    assert_eq!(events, vec!["run-1", "run-2", "comp-2", "comp-1"]);
}

#[test]
fn single_flight_coalesces_32_concurrent_readers_onto_one_loader() {
    let flight = Arc::new(SingleFlight::new());
    let loads = Arc::new(AtomicUsize::new(0));
    let barrier = Arc::new(Barrier::new(32));

    let mut handles = Vec::new();
    for _ in 0..32 {
        let f = Arc::clone(&flight);
        let l = Arc::clone(&loads);
        let b = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            b.wait();
            f.do_call::<u64, String, _>("hot-key", || {
                l.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(std::time::Duration::from_millis(15));
                Ok(42)
            })
        }));
    }

    for handle in handles {
        assert_eq!(handle.join().expect("join"), Ok(42));
    }
    assert_eq!(loads.load(Ordering::SeqCst), 1);
}
