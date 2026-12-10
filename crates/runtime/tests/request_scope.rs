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

#[test]
fn graph_discovery_returns_constructed_modules_only() {
    use orion_runtime::ModuleGraph;

    let mut graph = ModuleGraph::new();
    graph.add_module("orders", vec!["catalog"]);
    graph.add_module("catalog", vec![]);
    graph.declare_deferred("audit", vec!["orders"]);
    // Duplicate registration across pools: listed once, eager deps win.
    graph.declare_deferred("orders", vec!["audit"]);

    assert_eq!(
        graph.modules(),
        vec!["audit", "catalog", "orders"],
        "discovery lists exactly the registered graph, sorted across pools, deduplicated"
    );
    assert_eq!(
        graph.module_deps("orders"),
        Some(&["catalog"][..]),
        "eager registration takes precedence over the lazy duplicate"
    );
    assert_eq!(
        graph.module_deps("audit"),
        Some(&["orders"][..]),
        "lazy module dependencies are discoverable before activation"
    );
    assert_eq!(
        graph.module_deps("ghost"),
        None,
        "unconstructed modules cannot be discovered"
    );
}

#[test]
fn request_scope_identity_holds_only_until_eviction() {
    let mut container = ProviderCatalog::new();
    let builds = Arc::new(AtomicU64::new(0));
    let counter = Arc::clone(&builds);
    container.register::<Scoped, _>(Scope::RequestScope, vec![], move || {
        counter.fetch_add(1, Ordering::Relaxed);
        Scoped
    });

    let first = RequestId::from(1);
    let original = container.resolve_scoped::<Scoped>(&first).expect("first");
    // Saturate the bounded cache (MAX_REQUEST_CACHE = 64) with other requests.
    for id in 2..=80_u64 {
        container.resolve_scoped::<Scoped>(&RequestId::from(id)).expect("bounded");
    }
    let rebuilt = container.resolve_scoped::<Scoped>(&first).expect("rebuilt after eviction");
    assert!(
        !Arc::ptr_eq(&original, &rebuilt),
        "evicted per-request instance is rebuilt, not identical"
    );
    assert!(builds.load(Ordering::Relaxed) > 64, "eviction forced rebuilds beyond the bound");
}

#[test]
fn same_request_shares_instance_and_distinct_requests_do_not() {
    let mut container = ProviderCatalog::new();
    let builds = Arc::new(AtomicU64::new(0));
    let counter = Arc::clone(&builds);
    container.register::<Scoped, _>(Scope::RequestScope, vec![], move || {
        counter.fetch_add(1, Ordering::Relaxed);
        Scoped
    });

    let first = RequestId::from(41);
    let second = RequestId::from(42);
    let a = container.resolve_scoped::<Scoped>(&first).expect("first request builds");
    let b = container.resolve_scoped::<Scoped>(&first).expect("same request resolves again");
    assert!(Arc::ptr_eq(&a, &b), "same request observes the same durable instance");
    assert_eq!(builds.load(Ordering::Relaxed), 1, "built exactly once for the request");

    let c = container.resolve_scoped::<Scoped>(&second).expect("second request builds");
    assert!(!Arc::ptr_eq(&a, &c), "distinct requests never share the instance");
    assert_eq!(builds.load(Ordering::Relaxed), 2, "one build per distinct request");
}
