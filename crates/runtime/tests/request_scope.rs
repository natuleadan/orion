//! `RequestScope` caching is bounded, keyed by request and releasable.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use orion_runtime::{MAX_REQUEST_CACHE, RequestId, Scope, ProviderCatalog};

#[derive(Debug)]
struct Scoped;

#[test]
fn request_scope_caches_per_request_and_is_bounded() {
    let mut container = ProviderCatalog::new();
    let builds = Arc::new(AtomicU64::new(0));
    let counter = Arc::clone(&builds);
    container.register::<Scoped, _>(Scope::RequestScope, vec![], move || {
        counter.fetch_add(1, Ordering::Relaxed);
        Scoped
    });

    let first = RequestId::from(1);
    let second = RequestId::from(2);
    let a = container.resolve_scoped::<Scoped>(&first).expect("first");
    let again = container.resolve_scoped::<Scoped>(&first).expect("again");
    let b = container.resolve_scoped::<Scoped>(&second).expect("second");
    assert!(Arc::ptr_eq(&a, &again));
    assert!(!Arc::ptr_eq(&a, &b));
    assert_eq!(builds.load(Ordering::Relaxed), 2);

    container.release_request(&first);
    let reused = container.resolve_scoped::<Scoped>(&first).expect("reused");
    assert!(!Arc::ptr_eq(&a, &reused));
    assert_eq!(builds.load(Ordering::Relaxed), 3);

    for id in 10..=137_u64 {
        let request = RequestId::from(id);
        container.resolve_scoped::<Scoped>(&request).expect("bounded");
        assert!(container.request_cache_len() <= MAX_REQUEST_CACHE);
    }
}

#[test]
fn singleton_and_transient_are_not_cached_by_request() {
    let mut container = ProviderCatalog::new();
    container.register::<u32, _>(Scope::Singleton, vec![], || 7_u32);
    container.register::<u64, _>(Scope::Transient, vec![], || 9_u64);
    let request = RequestId::from(1);
    assert!(container.resolve_scoped::<u32>(&request).is_none());
    assert!(container.resolve_scoped::<u64>(&request).is_none());
    assert_eq!(container.request_cache_len(), 0);
}
