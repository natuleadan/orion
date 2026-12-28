//! Outbox recovery trait object and per-outbox lock namespace.

use std::future::Future;
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use orion_contracts::{BoxFuture, DistributedLockPort, DomainError};
use orion_data::{
    GenericInMemoryOutbox, OutboxContract, OutboxRecovery, OutboxRecord, OutboxStatus,
    GenericInMemoryUnitOfWork,
};

mod common;

use common::SpinFactory;

fn poll_once<F: Future>(fut: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    match pin!(fut).poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("future unexpectedly pending"),
    }
}

struct RecordingLock {
    names: Arc<Mutex<Vec<String>>>,
}

impl RecordingLock {
    fn new() -> Self {
        Self { names: Arc::new(Mutex::new(Vec::new())) }
    }
}

impl DistributedLockPort for RecordingLock {
    fn try_acquire<'a>(
        &'a self,
        lock_name: &'a str,
        _ttl_ms: u64,
    ) -> BoxFuture<'a, Result<Option<u64>, DomainError>> {
        self.names.lock().expect("names").push(lock_name.to_owned());
        Box::pin(async { Ok(Some(7)) })
    }

    fn release<'a>(&'a self, _lock_name: &'a str, _token: u64) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async { Ok(()) })
    }
}

fn record(id: &str) -> OutboxRecord {
    OutboxRecord {
        id: id.to_owned(),
        aggregate_id: "agg".to_owned(),
        topic: "topic".to_owned(),
        payload: b"{}".to_vec(),
        status: OutboxStatus::Pending,
        attempts: 0,
        created_ms: 0,
        lease_token: None,
        leased_until_ms: None,
    }
}

fn stage(outbox: &GenericInMemoryOutbox<SpinFactory>, id: &str) {
    let mut uow: Box<dyn orion_contracts::UnitOfWork> =
        Box::new(GenericInMemoryUnitOfWork::<SpinFactory>::new());
    outbox.append_in_tx(uow.as_mut(), record(id)).expect("stage");
    poll_once(uow.commit()).expect("commit");
}

#[test]
fn recovery_methods_work_through_trait_objects_and_lock_names_are_isolated() {
    let lock = Arc::new(RecordingLock::new());
    let first = GenericInMemoryOutbox::<SpinFactory>::new().with_lock_name("outbox:a");
    let second = GenericInMemoryOutbox::<SpinFactory>::new().with_lock_name("outbox:b");
    stage(&first, "ev-1");
    stage(&second, "ev-2");
    let first_dyn: &dyn OutboxContract = &first;
    let first_recovery: &dyn OutboxRecovery = &first;
    let second_dyn: &dyn OutboxContract = &second;
    let claimed_first = poll_once(first_dyn.claim_pending(lock.as_ref(), 10, 1_000)).expect("claim a");
    let claimed_second = poll_once(second_dyn.claim_pending(lock.as_ref(), 10, 1_000)).expect("claim b");
    assert_eq!(claimed_first.len(), 1);
    assert_eq!(claimed_second.len(), 1);
    assert_eq!(
        lock.names.lock().expect("names").as_slice(),
        &["outbox:a".to_owned(), "outbox:b".to_owned()],
        "each outbox acquires its own lock namespace"
    );
    let token = claimed_first[0].lease_token.expect("lease");
    assert_eq!(
        first_recovery.requeue_in_flight("ev-1", token, 3).expect("requeue"),
        OutboxStatus::Pending
    );
    let reclaimed = poll_once(first_dyn.claim_pending(lock.as_ref(), 10, 1_000)).expect("reclaim");
    assert_eq!(reclaimed.len(), 1);
    let token2 = reclaimed[0].lease_token.expect("lease2");
    assert_eq!(
        first_recovery.requeue_in_flight("ev-1", token2, 1).expect("terminal outbox failure"),
        OutboxStatus::DeadLetter
    );
    assert_eq!(
        first_recovery.reclaim_expired(10_000_000, 3).expect("reclaim expired"),
        0
    );
}
