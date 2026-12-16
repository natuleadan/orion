#![allow(missing_docs, reason = "integration test")]

use std::sync::Arc;
use std::sync::mpsc;
use std::time::Duration;

use orion_contracts::CancellationToken;
use orion_runtime::BoundedSemaphore;

#[test]
fn blocking_acquire_waits_for_release_and_fifo_hands_off() {
    let semaphore = BoundedSemaphore::new(1);
    let first = semaphore.try_acquire().expect("first permit");
    assert_eq!(semaphore.available_permits(), 0);
    assert!(semaphore.try_acquire().is_none(), "no slot while held");

    let (tx, rx) = mpsc::channel();
    let worker_sem = Arc::clone(&Arc::new(semaphore.clone()));
    let worker = std::thread::spawn(move || {
        let token = CancellationToken::new();
        let permit = worker_sem.acquire(&token).expect("acquire after release");
        tx.send(permit).expect("hand permit to main");
    });
    assert!(rx.recv_timeout(Duration::from_millis(200)).is_err(), "waiter stays queued while held");
    drop(first);
    let permit = rx.recv_timeout(Duration::from_secs(5)).expect("waiter acquires after release");
    assert_eq!(semaphore.available_permits(), 0, "slot transferred, not duplicated");
    drop(permit);
    worker.join().expect("worker finished");
    assert_eq!(semaphore.available_permits(), 1, "slot returned on drop");

    let explicit = semaphore.try_acquire().expect("permit for explicit release");
    explicit.release();
    assert_eq!(semaphore.available_permits(), 1, "explicit release returns the slot exactly once");
}

#[test]
fn cancelled_acquire_leaves_queue_without_consuming_a_slot() {
    let semaphore = BoundedSemaphore::new(1);
    let held = semaphore.try_acquire().expect("held permit");
    let token = CancellationToken::new();
    let (started_tx, started_rx) = mpsc::channel::<()>();
    let (done_tx, done_rx) = mpsc::channel();
    let worker_sem = semaphore.clone();
    let worker_token = token.clone();
    let worker = std::thread::spawn(move || {
        let _ = started_tx.send(());
        let result = worker_sem.acquire(&worker_token);
        let _ = done_tx.send(result.is_err());
    });
    started_rx.recv_timeout(Duration::from_secs(5)).expect("worker started");
    // Bounded poll until the waiter is queued (no fixed sleep synchronization).
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while semaphore.queued_waiters() == 0 {
        assert!(std::time::Instant::now() < deadline, "waiter never queued");
        std::thread::sleep(Duration::from_millis(5));
    }
    token.cancel();
    assert!(done_rx.recv_timeout(Duration::from_secs(5)).expect("worker reported"), "cancelled acquire errors");
    worker.join().expect("worker finished");
    assert_eq!(semaphore.queued_waiters(), 0, "cancelled waiter left the queue");
    drop(held);
    assert_eq!(semaphore.available_permits(), 1, "slot intact after cancellation");

    let already = CancellationToken::new();
    already.cancel();
    assert!(semaphore.acquire(&already).is_err(), "pre-cancelled acquire fails fast");
    assert_eq!(semaphore.available_permits(), 1, "pre-cancelled acquire consumed nothing");
}
