//! Cron publish mode: due ticks publish once, pause publishes never.

#![cfg(feature = "scheduler")]

use std::sync::Arc;

use orion_contracts::test_util::SyntheticClock;
use orion_contracts::{BoxFuture, DistributedLockPort, DomainError, ErrorKind, PubSubPort};
use orion_runtime::{
    CronExpr, CronPublisher, EventCodec, InMemoryPubSub, OverlapPolicy, Scheduler, TypedProducer,
};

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

struct StringCodec;

impl EventCodec<String> for StringCodec {
    fn encode(&self, value: &String) -> Result<Vec<u8>, DomainError> {
        Ok(value.clone().into_bytes())
    }

    fn decode(&self, bytes: &[u8]) -> Result<String, DomainError> {
        String::from_utf8(bytes.to_vec()).map_err(|_err| {
            DomainError::new(ErrorKind::InvalidInput, "DECODE_UTF8", "payload is not utf8")
        })
    }
}

fn setup() -> (Scheduler, Arc<InMemoryPubSub>, CronPublisher<String>, SyntheticClock) {
    let bus = Arc::new(InMemoryPubSub::new());
    let dyn_port: Arc<dyn PubSubPort> = Arc::<InMemoryPubSub>::clone(&bus);
    let producer = TypedProducer::<String>::new(dyn_port, "cron-jobs", Arc::new(StringCodec));
    let publisher = CronPublisher::new(
        "job",
        CronExpr::parse("* * * * *").expect("expr"),
        producer,
        String::from("tick"),
    );
    (Scheduler::new(), bus, publisher, SyntheticClock::new(120_000))
}

fn nightly(bus: &Arc<InMemoryPubSub>) -> CronPublisher<String> {
    let dyn_port: Arc<dyn PubSubPort> = Arc::<InMemoryPubSub>::clone(bus);
    CronPublisher::new(
        "nightly",
        CronExpr::parse("0 0 * * *").expect("expr"),
        TypedProducer::<String>::new(dyn_port, "cron-jobs", Arc::new(StringCodec)),
        String::from("tick"),
    )
}

#[test]
fn due_tick_publishes_once_per_slot() {
    run(async {
        let (mut scheduler, bus, publisher, clock) = setup();
        let lock = AllowLock;

        let first = publisher
            .tick(&mut scheduler, &clock, OverlapPolicy::SkipIfRunning, &lock)
            .await
            .expect("first tick");
        assert!(first, "due tick publishes");
        assert_eq!(bus.pending_len("cron-jobs"), 1);

        let again = publisher
            .tick(&mut scheduler, &clock, OverlapPolicy::SkipIfRunning, &lock)
            .await
            .expect("same slot");
        assert!(!again, "same slot never publishes twice");
        assert_eq!(bus.pending_len("cron-jobs"), 1);

        // Next minute, still marked running: overlap policy holds.
        let clock2 = SyntheticClock::new(180_000);
        let overlapped = publisher
            .tick(&mut scheduler, &clock2, OverlapPolicy::SkipIfRunning, &lock)
            .await
            .expect("overlap tick");
        assert!(!overlapped, "SkipIfRunning blocks while running");
        assert_eq!(bus.pending_len("cron-jobs"), 1);

        scheduler.mark_finished("job");
        let after_finish = publisher
            .tick(&mut scheduler, &clock2, OverlapPolicy::SkipIfRunning, &lock)
            .await
            .expect("after finish");
        assert!(after_finish, "next slot publishes after mark_finished");
        assert_eq!(bus.pending_len("cron-jobs"), 2);
    });
}

#[test]
fn paused_scheduler_publishes_nothing_and_never_catches_up() {
    run(async {
        let (mut scheduler, bus, publisher, clock) = setup();
        let lock = AllowLock;

        scheduler.pause();
        let paused = publisher
            .tick(&mut scheduler, &clock, OverlapPolicy::AllowConcurrent, &lock)
            .await
            .expect("paused tick");
        assert!(!paused, "paused tick publishes nothing");
        assert_eq!(bus.pending_len("cron-jobs"), 0, "mutation guard: no publish during pause");

        // Let several minutes elapse while paused: resume must not
        // replay them (no catch-up storm), only the current slot.
        clock.set_ms(600_000);
        scheduler.resume().expect("resume");
        let resumed = publisher
            .tick(&mut scheduler, &clock, OverlapPolicy::AllowConcurrent, &lock)
            .await
            .expect("resumed tick");
        assert!(resumed);
        assert_eq!(bus.pending_len("cron-jobs"), 1, "no catch-up storm on resume");
    });
}

#[test]
fn non_matching_cron_publishes_nothing() {
    run(async {
        let (mut scheduler, bus, _publisher, clock) = setup();
        let lock = AllowLock;
        let published = nightly(&bus)
            .tick(&mut scheduler, &clock, OverlapPolicy::AllowConcurrent, &lock)
            .await
            .expect("tick");
        assert!(!published);
        assert_eq!(bus.pending_len("cron-jobs"), 0);
    });
}

#[test]
fn failed_publish_consumes_the_slot_without_retry_storm() {
    run(async {
        let (mut scheduler, bus, publisher, clock) = setup();
        let lock = AllowLock;

        bus.deny_publishes();
        let err = publisher
            .tick(&mut scheduler, &clock, OverlapPolicy::AllowConcurrent, &lock)
            .await
            .expect_err("broker down surfaces typed");
        assert_eq!(err.code(), "PUBSUB_DOWN");
        assert_eq!(bus.pending_len("cron-jobs"), 0);

        bus.allow_publishes();
        let retry = publisher
            .tick(&mut scheduler, &clock, OverlapPolicy::AllowConcurrent, &lock)
            .await
            .expect("same slot after failure");
        assert!(!retry, "consumed slot does not retry within the slot");
        assert_eq!(bus.pending_len("cron-jobs"), 0, "no storm, no duplicate");
    });
}

#[test]
fn failed_publish_under_skip_if_running_stays_stuck_until_mark_finished() {
    run(async {
        let (mut scheduler, bus, publisher, clock) = setup();
        let lock = AllowLock;

        bus.deny_publishes();
        let err = publisher
            .tick(&mut scheduler, &clock, OverlapPolicy::SkipIfRunning, &lock)
            .await
            .expect_err("broker down surfaces typed");
        assert_eq!(err.code(), "PUBSUB_DOWN");

        bus.allow_publishes();
        let same_slot = publisher
            .tick(&mut scheduler, &clock, OverlapPolicy::SkipIfRunning, &lock)
            .await
            .expect("same slot");
        assert!(!same_slot, "slot consumed by the failed publish");

        let clock2 = SyntheticClock::new(180_000);
        let next_slot = publisher
            .tick(&mut scheduler, &clock2, OverlapPolicy::SkipIfRunning, &lock)
            .await
            .expect("next slot");
        assert!(!next_slot, "job stays running until mark_finished");
        assert_eq!(bus.pending_len("cron-jobs"), 0);

        scheduler.mark_finished("job");
        let after_finish = publisher
            .tick(&mut scheduler, &clock2, OverlapPolicy::SkipIfRunning, &lock)
            .await
            .expect("after mark_finished");
        assert!(after_finish, "mark_finished releases the job to publish");
        assert_eq!(bus.pending_len("cron-jobs"), 1);
    });
}

#[test]
fn shut_down_scheduler_publishes_nothing() {
    run(async {
        let (mut scheduler, bus, publisher, clock) = setup();
        let lock = AllowLock;
        scheduler.shutdown();
        let ran = publisher
            .tick(&mut scheduler, &clock, OverlapPolicy::AllowConcurrent, &lock)
            .await
            .expect("shut-down tick");
        assert!(!ran, "shut-down ticks publish nothing");
        assert_eq!(bus.pending_len("cron-jobs"), 0);
        assert!(scheduler.resume().is_err(), "resume after shutdown is rejected");
    });
}
