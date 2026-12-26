//! Transaction scope (`TxScope`) single-ownership tests.

mod common;

use common::SpinFactory;

#[test]
fn tx_scope_commits_once_then_reports_closed() {
    use core::future::Future;
    use core::task::{Context, Poll, Waker};
    use orion_data::{GenericInMemoryUnitOfWork, TxScope};
    fn block_on<F: Future>(f: F) -> F::Output {
        let mut f = core::pin::pin!(f);
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        match f.as_mut().poll(&mut cx) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("uow future must be immediately ready"),
        }
    }
    let mut scope = TxScope::new(Box::new(
        GenericInMemoryUnitOfWork::<SpinFactory>::new(),
    ));
    assert!(!scope.is_closed());
    assert!(scope.with_uow(|_| ()).is_some());
    block_on(scope.commit()).expect("commit");
    assert!(scope.is_closed());
    assert!(block_on(scope.commit()).is_err());
}
