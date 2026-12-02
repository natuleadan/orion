//! Commit atomicity when one transaction stages several events for the same outbox.

use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker};

use orion_contracts::{BoxFuture, DistributedLockPort, DomainError, UnitOfWork};
use orion_data::{
    GenericInMemoryOutbox, GenericInMemoryUnitOfWork, OutboxContract, OutboxRecord, OutboxStatus,
};

mod common;

use common::SpinFactory;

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
    let outbox = GenericInMemoryOutbox::<SpinFactory>::new();
    let mut transaction: Box<dyn UnitOfWork> =
        Box::new(GenericInMemoryUnitOfWork::<SpinFactory>::new());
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

#[test]
fn replay_frozen_outbox_corpus_with_assertions() {
    use std::fs;
    use std::path::Path;
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/outbox");
    let mut files: Vec<_> = fs::read_dir(&dir)
        .expect("corpus/outbox")
        .flatten()
        .map(|entry| entry.path())
        .collect();
    files.sort();
    assert!(files.len() >= 3, "frozen outbox corpus");
    for path in files {
        let raw = fs::read_to_string(&path).expect("seed");
        let name = path.file_name().expect("name").to_string_lossy().to_string();
        let outbox = GenericInMemoryOutbox::<SpinFactory>::new();
        let mut transaction: Box<dyn UnitOfWork> =
            Box::new(GenericInMemoryUnitOfWork::<SpinFactory>::new());
        let mut staged = 0_u64;
        for chunk in raw.split("\"id\":\"").skip(1) {
            let id = chunk.split('"').next().unwrap_or("");
            let data = chunk
                .split("\"data\":\"")
                .nth(1)
                .and_then(|rest| rest.split('"').next())
                .unwrap_or("");
            let mut record = record(id);
            record.payload = data.as_bytes().to_vec();
            if outbox.append_in_tx(transaction.as_mut(), record).is_ok() {
                staged += 1;
            }
        }
        poll_once(transaction.commit()).expect("commit");
        let stored = u64::try_from(outbox.snapshot().expect("snapshot").len()).unwrap_or(u64::MAX);
        assert_eq!(stored, staged, "corpus seed {name} replays exactly");
        if name.contains("two_events") {
            assert_eq!(stored, 2);
        }
        if name.contains("empty") {
            assert_eq!(stored, 0);
        }
    }
}
