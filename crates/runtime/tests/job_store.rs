//! Durable job store mirroring: transitions, fail-closed paths, restore.

#![cfg(feature = "work")]

use std::sync::Arc;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use orion_contracts::{DomainError, ErrorKind};
use orion_runtime::{
    InMemoryJobStore, JobLane, JobQueue, JobRecord, JobStatus, JobStorePort,
};

#[derive(Debug, Default)]
struct FlakyStore {
    inner: InMemoryJobStore,
    fail_puts_after: AtomicUsize,
    puts: AtomicUsize,
}

impl FlakyStore {
    fn failing_after(successes: usize) -> Arc<Self> {
        Arc::new(Self {
            inner: InMemoryJobStore::new(),
            fail_puts_after: AtomicUsize::new(successes),
            puts: AtomicUsize::new(0),
        })
    }
}

impl JobStorePort for FlakyStore {
    fn put(&self, record: &JobRecord) -> Result<(), DomainError> {
        let call = self.puts.fetch_add(1, Ordering::Relaxed);
        if call >= self.fail_puts_after.load(Ordering::Relaxed) {
            return Err(DomainError::new(
                ErrorKind::Internal,
                "STORE_DOWN",
                "store unavailable",
            ));
        }
        self.inner.put(record)
    }

    fn get(&self, id: &str) -> Result<Option<JobRecord>, DomainError> {
        self.inner.get(id)
    }

    fn remove(&self, id: &str) -> Result<bool, DomainError> {
        self.inner.remove(id)
    }

    fn ids(&self) -> Vec<String> {
        self.inner.ids()
    }
}

fn stored(store: &dyn JobStorePort, id: &str) -> JobStatus {
    store.get(id).expect("readable").expect("mirrored").status
}

#[test]
fn transitions_mirror_into_the_store_and_restore_reclaims_once() {
    let store: Arc<dyn JobStorePort> = Arc::new(InMemoryJobStore::new());
    let mut queue = JobQueue::default().with_store(Arc::clone(&store));
    queue
        .enqueue("job-1", JobLane::Standard, None, 100)
        .expect("enqueue mirrors");
    assert_eq!(stored(&*store, "job-1"), JobStatus::Pending);

    let leased = queue.pop_next(150).expect("lease mirrors");
    assert_eq!(leased.id, "job-1");
    assert_eq!(stored(&*store, "job-1"), JobStatus::Processing);

    // Boot recovery in a fresh queue: the unconfirmed claim returns
    // to Pending exactly once and can be reclaimed, then completed.
    let mut restored = JobQueue::default().with_store(Arc::clone(&store));
    assert_eq!(restored.restore_from_store().expect("restores"), 1);
    assert_eq!(
        restored.get("job-1").expect("restored").status,
        JobStatus::Pending,
        "processing restores as pending (reclaimable)"
    );
    let reclaimed = restored.pop_next(200).expect("reclaim leases once");
    assert_eq!(reclaimed.id, "job-1");
    restored.complete("job-1", 250);
    assert_eq!(stored(&*store, "job-1"), JobStatus::Completed);
    assert!(restored.pop_next(300).is_none(), "completed job never leases twice");
}

#[test]
fn enqueue_rolls_back_when_the_store_rejects() {
    let store: Arc<dyn JobStorePort> = FlakyStore::failing_after(0);
    let mut queue = JobQueue::default().with_store(store);
    let err = queue
        .enqueue("job-x", JobLane::Standard, None, 10)
        .expect_err("store failure must reject the enqueue");
    assert_eq!(err.code(), "STORE_DOWN", "store error surfaces verbatim: {err:?}");
    assert!(queue.get("job-x").is_none(), "rolled back: no phantom job");
    assert!(queue.pop_next(20).is_none(), "rolled back: nothing to lease");
    assert_eq!(queue.persist_failures(), 1);
}

#[test]
fn lease_fails_closed_when_the_store_rejects_the_claim() {
    // First put (enqueue) succeeds; the lease put fails.
    let store = FlakyStore::failing_after(1);
    let port: Arc<dyn JobStorePort> = Arc::<FlakyStore>::clone(&store);
    let mut queue = JobQueue::default().with_store(port);
    queue.enqueue("job-y", JobLane::Standard, None, 10).expect("enqueue stored");

    assert!(queue.pop_next(500).is_none(), "unconfirmed lease must not be handed out");
    assert_eq!(
        queue.get("job-y").expect("still present").status,
        JobStatus::Pending,
        "job stays pending after a failed lease mirror"
    );
    assert_eq!(queue.persist_failures(), 1);
    assert_eq!(
        store.inner.get("job-y").expect("readable").expect("stored").status,
        JobStatus::Pending
    );
}

#[test]
fn terminal_mirror_failure_reverts_and_restore_reclaims_once() {
    // Enqueue + lease puts succeed; the completion put fails.
    let store = FlakyStore::failing_after(2);
    let port: Arc<dyn JobStorePort> = Arc::<FlakyStore>::clone(&store);
    let mut queue = JobQueue::default().with_store(port);
    queue.enqueue("job-z", JobLane::Standard, None, 0).expect("enqueue");
    queue.pop_next(10).expect("lease");
    queue.complete("job-z", 20);

    assert_eq!(queue.persist_failures(), 1, "rejected completion mirror is counted");
    assert_eq!(
        queue.get("job-z").expect("present").status,
        JobStatus::Processing,
        "reverted: an unconfirmed completion is never asserted"
    );
    assert!(
        !queue.drain_events().iter().any(|event| event.status == JobStatus::Completed),
        "no Completed event for an unconfirmed transition"
    );
    assert_eq!(
        store.inner.get("job-z").expect("readable").expect("stored").status,
        JobStatus::Processing
    );

    // Store recovers; restore into a fresh queue reclaims exactly once.
    store.fail_puts_after.store(1_000, Ordering::Relaxed);
    let port: Arc<dyn JobStorePort> = Arc::<FlakyStore>::clone(&store);
    let mut restored = JobQueue::default().with_store(port);
    assert_eq!(restored.restore_from_store().expect("restores"), 1);
    let reclaimed = restored.pop_next(30).expect("reclaimed once");
    assert_eq!(reclaimed.id, "job-z");
    restored.complete("job-z", 40);
    assert_eq!(
        store.inner.get("job-z").expect("readable").expect("stored").status,
        JobStatus::Completed
    );
    assert!(restored.pop_next(50).is_none(), "completed exactly once after recovery");
}

#[test]
fn reenqueue_failure_restores_previous_terminal_record() {
    // Enqueue, lease, and completion puts succeed; the re-enqueue put fails.
    let store = FlakyStore::failing_after(3);
    let port: Arc<dyn JobStorePort> = Arc::<FlakyStore>::clone(&store);
    let mut queue = JobQueue::default().with_store(port);
    queue.enqueue("job-t", JobLane::Standard, None, 0).expect("enqueue");
    queue.pop_next(10).expect("lease");
    queue.complete("job-t", 20);
    assert_eq!(queue.get("job-t").expect("present").status, JobStatus::Completed);

    let err = queue
        .enqueue("job-t", JobLane::Standard, None, 30)
        .expect_err("store rejects the re-enqueue");
    assert_eq!(err.code(), "STORE_DOWN");
    assert_eq!(
        queue.get("job-t").expect("still present").status,
        JobStatus::Completed,
        "previous terminal record restored, not deleted"
    );
    assert_eq!(
        store.inner.get("job-t").expect("readable").expect("stored").status,
        JobStatus::Completed
    );
    assert_eq!(queue.persist_failures(), 1);
}

#[test]
fn delete_and_eviction_remove_from_the_store() {
    let store: Arc<dyn JobStorePort> = Arc::new(InMemoryJobStore::new());
    let mut queue = JobQueue::default().with_store(Arc::clone(&store));
    queue.enqueue("gone", JobLane::Standard, None, 0).expect("enqueue");
    queue.enqueue("old", JobLane::Standard, None, 0).expect("enqueue");
    queue.complete("old", 5);

    queue.delete("gone").expect("delete pending");
    assert!(store.get("gone").expect("readable").is_none(), "delete mirrors removal");
    assert!(queue.delete("gone").is_err(), "second delete reports missing");

    let evicted = queue.evict_expired(10_000, 1_000);
    assert_eq!(evicted, 1, "completed job expires");
    assert!(store.get("old").expect("readable").is_none(), "eviction mirrors removal");
}

#[test]
fn restore_skips_duplicates_and_keeps_terminal_polling_truth() {
    let store: Arc<dyn JobStorePort> = Arc::new(InMemoryJobStore::new());
    let mut queue = JobQueue::default().with_store(Arc::clone(&store));
    queue.enqueue("done", JobLane::Standard, None, 0).expect("enqueue");
    queue.pop_next(1).expect("lease");
    queue.complete("done", 2);
    queue.enqueue("dead", JobLane::Vip, None, 3).expect("enqueue");
    queue.move_to_dlq("dead", 4);

    let mut restored = JobQueue::default().with_store(Arc::clone(&store));
    // A second restore over the same queue must not duplicate lanes.
    assert_eq!(restored.restore_from_store().expect("restores"), 2);
    assert_eq!(restored.restore_from_store().expect("restores"), 0, "already-present ids are skipped");
    assert_eq!(restored.get("done").expect("kept").status, JobStatus::Completed);
    assert!(restored.dlq().iter().any(|id| id == "dead"), "dlq membership restores");
    assert_eq!(store.ids().len(), 2);
}

#[test]
fn reaper_reclaim_over_the_store_never_double_effects() {
    let store: Arc<dyn JobStorePort> = Arc::new(InMemoryJobStore::new());
    let mut queue = JobQueue::default().with_store(Arc::clone(&store));
    queue.enqueue("job-r", JobLane::Standard, None, 0).expect("enqueue");
    let _first_lease = queue.pop_next(10).expect("first lease");

    // Lease expires: reaper requeues (mirrored), one reclaim only.
    assert_eq!(queue.reap_stuck(5_000, 1_000, 3), 1);
    assert_eq!(stored(&*store, "job-r"), JobStatus::Pending);
    let second = queue.pop_next(5_100).expect("reclaimed once");
    assert_eq!(second.id, "job-r");
    assert_eq!(second.attempts, 1, "attempt counter survives the reclaim");
    queue.complete("job-r", 5_200);
    assert!(queue.pop_next(5_300).is_none(), "no second effect after completion");
    assert_eq!(stored(&*store, "job-r"), JobStatus::Completed);
}

#[test]
fn queue_without_store_behaves_as_before() {
    let mut queue = JobQueue::default();
    queue.enqueue("plain", JobLane::Standard, None, 0).expect("enqueue");
    assert_eq!(queue.restore_from_store().expect("restores"), 0, "no store attached: nothing to restore");
    assert_eq!(queue.persist_failures(), 0);
}

#[test]
fn shared_store_handle_is_cloneable_across_queues() {
    let store: Arc<dyn JobStorePort> = Arc::new(InMemoryJobStore::new());
    let mirror = Arc::clone(&store);
    let lock = StdMutex::new(Arc::clone(&mirror));
    let _guard = lock.lock().expect("lock");
    let mut queue = JobQueue::default().with_store(store);
    queue.enqueue("shared", JobLane::Vip, None, 42).expect("enqueue");
    assert_eq!(mirror.get("shared").expect("readable").expect("stored").updated_at_ms, 42);
}
