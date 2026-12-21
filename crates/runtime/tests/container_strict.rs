//! Integration tests for strict DI container guarantees and eager boot.

use std::any::TypeId;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use orion_runtime::{ModuleGraph, RuntimeError, Scope, ProviderCatalog};

#[derive(Debug)]
struct LeafService {
    version: usize,
}

#[derive(Debug)]
struct ConsumerService {
    leaf: Option<Arc<LeafService>>,
}

#[derive(Debug)]
struct RequestScopedService;

#[derive(Debug)]
struct AsyncSingletonService;

#[derive(Debug)]
struct AsyncRequestService;

#[derive(Debug)]
struct DependencyNodeFirst;

#[derive(Debug)]
struct DependencyNodeSecond;

#[test]
fn duplicate_registration_is_rejected_and_override_clears_cache() {
    let mut container = ProviderCatalog::new();
    container
        .try_register(Scope::Singleton, vec![], || LeafService { version: 1 })
        .expect("initial register");

    assert_eq!(
        container.try_register(Scope::Singleton, vec![], || LeafService { version: 2 }),
        Err(RuntimeError::ProviderAlreadyRegistered),
        "sync duplicate must fail with ProviderAlreadyRegistered"
    );

    let first = container
        .resolve_strict::<LeafService>()
        .expect("strict singleton resolve");
    assert_eq!(first.version, 1);

    container
        .replace_provider(Scope::Singleton, vec![], || LeafService { version: 99 })
        .expect("override replaces registered provider");
    let replaced = container
        .resolve_strict::<LeafService>()
        .expect("strict resolve after override");
    assert_eq!(replaced.version, 99, "override must clear stale cached instance");

    assert_eq!(
        container.replace_provider(Scope::Transient, vec![], || ConsumerService { leaf: None }),
        Err(RuntimeError::ProviderNotFound),
        "overriding an unregistered type must fail"
    );
}

#[test]
fn unscoped_resolution_forbids_request_scoped_providers() {
    let mut container = ProviderCatalog::new();
    container
        .try_register(Scope::RequestScope, vec![], || RequestScopedService)
        .expect("register request-scoped");

    assert!(
        container.try_resolve::<RequestScopedService>().is_none(),
        "try_resolve must not fabricate uncached request-scoped instances"
    );
    assert_eq!(
        container.resolve_strict::<RequestScopedService>().err(),
        Some(RuntimeError::SingletonRequestCapture),
        "resolve_strict must report SingletonRequestCapture for RequestScope"
    );
    assert_eq!(
        container.resolve_strict::<LeafService>().err(),
        Some(RuntimeError::ProviderNotFound),
        "unregistered type returns ProviderNotFound"
    );
}

#[tokio::test]
async fn async_dependencies_participate_in_scope_validation_and_duplicate_checks() {
    let mut container = ProviderCatalog::new();
    container
        .register_async_with_deps(Scope::RequestScope, vec![], || {
            Box::pin(async { Ok(AsyncRequestService) })
        })
        .expect("async request service");
    container
        .register_async_with_deps(
            Scope::Singleton,
            vec![TypeId::of::<AsyncRequestService>()],
            || Box::pin(async { Ok(AsyncSingletonService) }),
        )
        .expect("async singleton depending on request scope");

    assert_eq!(
        container.validate_scopes(),
        Err(RuntimeError::SingletonRequestCapture),
        "singleton async provider capturing request-scoped dep must violate scopes"
    );
    assert_eq!(
        container.register_async_with_deps(Scope::Singleton, vec![], || {
            Box::pin(async { Ok(AsyncSingletonService) })
        }),
        Err(RuntimeError::ProviderAlreadyRegistered),
        "async duplicate registration must fail"
    );
}

#[test]
fn eager_singletons_build_in_topological_order_and_reject_cycles() {
    let order = Arc::new(std::sync::Mutex::new(Vec::<&'static str>::new()));
    let order_leaf = Arc::clone(&order);
    let order_consumer = Arc::clone(&order);
    let lazy_constructions = Arc::new(AtomicUsize::new(0));
    let lazy_counter = Arc::clone(&lazy_constructions);

    let mut container = ProviderCatalog::new();
    let leaf_ref = container.deferred_ref::<LeafService>();
    container
        .register_eager(vec![TypeId::of::<LeafService>()], move || {
            order_consumer.lock().expect("order lock").push("consumer");
            ConsumerService { leaf: leaf_ref.get() }
        })
        .expect("register eager consumer");
    container
        .register_eager(vec![], move || {
            order_leaf.lock().expect("order lock").push("leaf");
            LeafService { version: 7 }
        })
        .expect("register eager leaf");
    container
        .try_register(Scope::Singleton, vec![], move || {
            lazy_counter.fetch_add(1, Ordering::Relaxed);
            RequestScopedService
        })
        .expect("register lazy singleton");

    let built = container.build_eager().expect("eager build succeeds");
    assert_eq!(built, 2, "only the two eager singletons construct on build_eager");
    assert_eq!(lazy_constructions.load(Ordering::Relaxed), 0);
    assert_eq!(
        *order.lock().expect("order lock"),
        vec!["leaf", "consumer"],
        "dependency initializes before dependent"
    );
    let consumer = container
        .resolve_strict::<ConsumerService>()
        .expect("cached consumer");
    assert_eq!(consumer.leaf.as_ref().map(|leaf| leaf.version), Some(7));

    let mut cyclic = ProviderCatalog::new();
    cyclic
        .register_eager(vec![TypeId::of::<DependencyNodeSecond>()], || DependencyNodeFirst)
        .expect("cycle A");
    cyclic
        .register_eager(vec![TypeId::of::<DependencyNodeFirst>()], || DependencyNodeSecond)
        .expect("cycle B");
    assert_eq!(
        cyclic.build_eager(),
        Err(RuntimeError::DiCycleDetected),
        "cyclic eager dependencies must fail cleanly"
    );

    let _unused = ModuleGraph::new();
}
