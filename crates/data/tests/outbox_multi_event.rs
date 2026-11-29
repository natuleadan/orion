//! Commit atomicity when one transaction stages several events for the same outbox.

use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker};

use orion_contracts::{BoxFuture, DistributedLockPort, DomainError, UnitOfWork};
use orion_data::{
    InMemoryOutbox, InMemoryUnitOfWork, OutboxContract, OutboxRecord, OutboxStatus,
};

fn poll_once<F: Future>(future: F) -> F::Output {
    let waker = Waker::noop();
    let mut context = Context::from_waker(waker);
    let pinned = pin!(future);
    match pinned.poll(&mut context) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("in-memory future unexpectedly yielded Pending"),
    }
}

struct SingleFlightLock(AtomicBool);

impl DistributedLockPort for SingleFlightLock {
    fn try_acquire<'a>(
        &'a self,
        _lock_name: &'a str,
        _ttl_ms: u64,
    ) -> BoxFuture<'a, Result<Option<u64>, DomainError>> {
        Box::pin(async {
            if self
                .0
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                Ok(Some(7))
            } else {
                Ok(None)
            }
        })
    }

    fn release<'a>(
        &'a self,
        _lock_name: &'a str,
        _fencing_token: u64,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async {
            self.0.store(false, Ordering::SeqCst);
            Ok(())
        })
    }
}

fn record(id: &str) -> OutboxRecord {
    OutboxRecord {
        id: id.to_owned(),
        aggregate_id: "order-1".to_owned(),
        topic: "orders.created".to_owned(),
        payload: b"{}".to_vec(),
        status: OutboxStatus::Pending,
        attempts: 0,
        created_ms: 0,
        lease_token: None,
        leased_until_ms: None,
    }
}

#[test]
fn one_transaction_commits_two_events_to_the_same_outbox() {
    let outbox = InMemoryOutbox::new();
    let mut transaction: Box<dyn UnitOfWork> = Box::new(InMemoryUnitOfWork::new());
    outbox
        .append_in_tx(transaction.as_mut(), record("event-1"))
        .expect("stage first");
    outbox
        .append_in_tx(transaction.as_mut(), record("event-2"))
        .expect("stage second");
    poll_once(transaction.commit()).expect("commit");
    assert_eq!(outbox.snapshot().expect("snapshot").len(), 2);

    let lock = SingleFlightLock(AtomicBool::new(false));
    let claimed = poll_once(outbox.claim_pending(&lock, 2, 0)).expect("claim");
    assert_eq!(claimed.len(), 2);
    for event in claimed {
        let token = event.lease_token.expect("lease token");
        outbox
            .mark_dispatched(&event.id, token)
            .expect("mark dispatched");
    }
    let stored = outbox.snapshot().expect("final snapshot");
    assert!(stored
        .iter()
        .all(|event| event.status == OutboxStatus::Dispatched));
}
