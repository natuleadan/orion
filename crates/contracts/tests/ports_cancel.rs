//! Cancel-safe unit-of-work tests kept outside `contracts/src` (ports stay unimplemented).

use std::boxed::Box;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker};

use orion_contracts::CancellationToken;
use orion_contracts::DomainError;
use orion_contracts::ports::{
    BoxFuture, CancelGuard, CancelSafeUnitOfWork, UnitOfWork, revert_on_cancel,
};

#[derive(Debug)]
struct FakeWork {
    reverted: Arc<AtomicBool>,
    committed: Arc<AtomicBool>,
}

impl UnitOfWork for FakeWork {
    fn commit(self: Box<Self>) -> BoxFuture<'static, Result<(), DomainError>> {
        let committed = Arc::clone(&self.committed);
        Box::pin(async move {
            committed.store(true, Ordering::SeqCst);
            Ok(())
        })
    }

    fn rollback(self: Box<Self>) -> BoxFuture<'static, Result<(), DomainError>> {
        Box::pin(async { Ok(()) })
    }

    fn as_any_mut(&mut self) -> &mut dyn core::any::Any {
        self
    }
}

impl CancelSafeUnitOfWork for FakeWork {
    fn revert_on_cancel(&mut self) {
        self.reverted.store(true, Ordering::SeqCst);
    }
}

#[test]
fn guard_drop_reverts_without_committing() {
    let reverted = Arc::new(AtomicBool::new(false));
    let committed = Arc::new(AtomicBool::new(false));
    let guard = CancelGuard::new(Box::new(FakeWork {
        reverted: Arc::clone(&reverted),
        committed: Arc::clone(&committed),
    }));
    drop(guard);
    assert!(reverted.load(Ordering::SeqCst), "drop must revert the work");
    assert!(!committed.load(Ordering::SeqCst), "drop must never commit");
}

#[test]
fn abrupt_future_drop_reverts_mid_await() {
    let reverted = Arc::new(AtomicBool::new(false));
    let committed = Arc::new(AtomicBool::new(false));
    let token = CancellationToken::new();
    let work = Box::new(FakeWork {
        reverted: Arc::clone(&reverted),
        committed: Arc::clone(&committed),
    });
    {
        let mut future = core::pin::pin!(revert_on_cancel(work, &token, || async {
            core::future::pending::<Result<u8, DomainError>>().await
        }));
        let mut context = Context::from_waker(Waker::noop());
        assert!(matches!(future.as_mut().poll(&mut context), Poll::Pending));
    }
    assert!(reverted.load(Ordering::SeqCst), "mid-await drop must revert");
    assert!(!committed.load(Ordering::SeqCst), "mid-await drop must not commit");
}

#[test]
fn commit_consumes_guard_without_revert() {
    let reverted = Arc::new(AtomicBool::new(false));
    let committed = Arc::new(AtomicBool::new(false));
    let guard = CancelGuard::new(Box::new(FakeWork {
        reverted: Arc::clone(&reverted),
        committed: Arc::clone(&committed),
    }));
    let mut future = core::pin::pin!(guard.commit());
    let mut context = Context::from_waker(Waker::noop());
    assert!(matches!(future.as_mut().poll(&mut context), Poll::Ready(Ok(()))));
    assert!(committed.load(Ordering::SeqCst), "explicit commit must confirm");
    assert!(!reverted.load(Ordering::SeqCst), "commit must not revert");
}
