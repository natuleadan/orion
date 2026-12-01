//! Asynchronous singleton factories retry cleanly after a failure.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, Waker};

use orion_contracts::BoxFuture;
use orion_runtime::{RuntimeError, Scope, ProviderCatalog};

/// Drives an immediately-ready future without adding an executor dependency.
fn block_on<F: Future>(future: F) -> F::Output {
    let waker = Waker::noop();
    let mut context = Context::from_waker(waker);
    let mut pinned = std::pin::pin!(future);
    match pinned.as_mut().poll(&mut context) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("async provider future must be immediately ready"),
    }
}

#[derive(Debug)]
struct Provider;

#[test]
fn async_singleton_retries_after_factory_failure() {
    block_on(async {
        let mut container = ProviderCatalog::new();
        let calls = Arc::new(AtomicU64::new(0));
        let counter = Arc::clone(&calls);
        container.register_async::<Provider, _>(Scope::Singleton, move || {
            let counter = Arc::clone(&counter);
            let future: BoxFuture<'static, Result<Provider, RuntimeError>> = Box::pin(async move {
                let attempt = counter.fetch_add(1, Ordering::Relaxed) + 1;
                if attempt == 1 {
                    Err(RuntimeError::PluginFatal)
                } else {
                    Ok(Provider)
                }
            });
            future
        });

        assert!(matches!(
            container.try_resolve_async::<Provider>().await,
            Err(RuntimeError::PluginFatal)
        ));
        let first = container
            .try_resolve_async::<Provider>()
            .await
            .expect("retry")
            .expect("provider");
        let second = container
            .try_resolve_async::<Provider>()
            .await
            .expect("cached")
            .expect("provider");
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(calls.load(Ordering::Relaxed), 2);
        assert!(container.try_resolve_async::<u32>().await.is_err());
    });
}

#[test]
fn async_transient_rebuilds_on_every_resolution() {
    block_on(async {
        let mut container = ProviderCatalog::new();
        let calls = Arc::new(AtomicU64::new(0));
        let counter = Arc::clone(&calls);
        container.register_async::<Provider, _>(Scope::Transient, move || {
            let counter = Arc::clone(&counter);
            let future: BoxFuture<'static, Result<Provider, RuntimeError>> = Box::pin(async move {
                counter.fetch_add(1, Ordering::Relaxed);
                Ok(Provider)
            });
            future
        });
        let first = container
            .try_resolve_async::<Provider>()
            .await
            .expect("first")
            .expect("provider");
        let second = container
            .try_resolve_async::<Provider>()
            .await
            .expect("second")
            .expect("provider");
        assert!(!Arc::ptr_eq(&first, &second));
        assert_eq!(calls.load(Ordering::Relaxed), 2);
    });
}
