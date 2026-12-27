//! Integration tests for DI catalog, deferred references, eager async rollback,
//! per-provider health telemetry, and module graph validation.

use std::any::TypeId;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use orion_contracts::{BoxFuture, CallContext, DomainError, ErrorKind};
use orion_runtime::{
    ComponentRegistry, ManagedComponent, ModuleGraph, ProviderCatalog, RuntimeError, Scope,
};

#[derive(Debug)]
struct Seed(u32);

#[derive(Debug)]
struct DepA(u32);

#[derive(Debug)]
struct DepB;

#[derive(Debug)]
struct RequestOnly;

#[derive(Debug)]
struct Missing;

#[derive(Debug)]
struct NoopComponent(&'static str);

impl ManagedComponent for NoopComponent {
    fn name(&self) -> &str {
        self.0
    }
    fn activate<'a>(&'a self, _ctx: &'a CallContext) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async { Ok(()) })
    }
    fn liveness<'a>(&'a self, _ctx: &'a CallContext) -> BoxFuture<'a, Result<String, DomainError>> {
        Box::pin(async { Ok(String::from("ready")) })
    }
    fn deactivate<'a>(&'a self, _ctx: &'a CallContext) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async { Ok(()) })
    }
}

#[test]
fn inventory_lists_registered_providers_by_scope() {
    let mut catalog = ProviderCatalog::default();
    catalog.register_singleton::<String, _>(vec![TypeId::of::<u32>()], || String::from("seed"));
    catalog.register_transient::<u32, _>(vec![], || 7_u32);
    let inventory = catalog.inventory();
    let singleton = inventory
        .iter()
        .find(|entry| entry.name.ends_with("alloc::string::String"))
        .expect("singleton listed");
    assert_eq!(singleton.scope, "singleton");
    assert!(!singleton.async_provider);
    assert!(!singleton.cached);
    assert_eq!(singleton.dependency_count, 1);
    let transient = inventory
        .iter()
        .find(|entry| entry.scope == "transient")
        .expect("transient listed");
    assert_eq!(transient.dependency_count, 0);
    assert!(
        inventory
            .windows(2)
            .all(|pair| (pair[0].scope, &pair[0].name) <= (pair[1].scope, &pair[1].name)),
        "sorted by scope then name"
    );
}

#[tokio::test]
async fn async_singleton_resolution_publishes_deferred_ref() {
    let mut catalog = ProviderCatalog::new();
    let deferred = catalog.deferred_ref::<Seed>();
    assert!(deferred.get().is_none(), "pending before resolution");
    catalog.register_async_singleton::<Seed, _>(|| Box::pin(async { Ok(Seed(77)) }));
    let resolved = catalog
        .try_resolve_async::<Seed>()
        .await
        .expect("async resolve succeeds")
        .expect("value present");
    assert_eq!(resolved.0, 77);
    let published = deferred.get().expect("deferred ref published on async resolve");
    assert!(Arc::ptr_eq(&resolved, &published));
    let waited = deferred.wait().await.expect("wait yields ready instance");
    assert!(Arc::ptr_eq(&resolved, &waited));
}

#[tokio::test]
async fn resolve_optional_propagates_scope_and_factory_errors() {
    let mut catalog = ProviderCatalog::new();
    catalog.register_request_scoped::<RequestOnly, _>(Vec::new(), || RequestOnly);
    catalog.register_async_singleton::<DepA, _>(|| {
        Box::pin(async { Err(RuntimeError::QueueFull) })
    });

    assert!(
        catalog.resolve_optional::<Missing>().expect("missing is Ok(None)").is_none(),
        "unregistered sync provider returns Ok(None)"
    );
    assert_eq!(
        catalog.resolve_optional::<RequestOnly>().expect_err("request scope capture fails"),
        RuntimeError::SingletonRequestCapture
    );
    assert!(
        catalog
            .resolve_optional_async::<Missing>()
            .await
            .expect("missing async is Ok(None)")
            .is_none()
    );
    assert_eq!(
        catalog
            .resolve_optional_async::<DepA>()
            .await
            .expect_err("async factory error propagates"),
        RuntimeError::QueueFull
    );
}

#[tokio::test]
async fn replace_provider_preserves_eager_and_clears_stale_async_entry() {
    let mut catalog = ProviderCatalog::new();
    catalog.register_eager::<Seed, _>(Vec::new(), || Seed(1)).expect("eager registers");
    catalog
        .replace_provider::<Seed, _>(Scope::Singleton, Vec::new(), || Seed(2))
        .expect("replace succeeds");
    assert_eq!(catalog.build_eager().expect("eager still runs"), 1);
    assert_eq!(catalog.resolve_strict::<Seed>().expect("replaced value").0, 2);

    catalog.register_async_singleton::<DepA, _>(|| Box::pin(async { Ok(DepA(10)) }));
    catalog
        .replace_provider::<DepA, _>(Scope::Singleton, Vec::new(), || DepA(20))
        .expect("sync replace clears async");
    assert_eq!(catalog.resolve_strict::<DepA>().expect("sync value").0, 20);
    assert_eq!(
        catalog.try_resolve_async::<DepA>().await.expect_err("stale async cleared"),
        RuntimeError::ProviderNotFound
    );

    catalog
        .replace_async_provider::<Seed, _>(Scope::Singleton, Vec::new(), || {
            Box::pin(async { Ok(Seed(33)) })
        })
        .expect("async replace succeeds");
    assert_eq!(catalog.build_eager_async().await.expect("eager preserved on async replace"), 1);
    assert_eq!(
        catalog.try_resolve_async::<Seed>().await.expect("async ok").expect("present").0,
        33
    );
}

#[tokio::test]
async fn provider_vitals_tracks_constructs_and_errors_per_provider() {
    let mut catalog = ProviderCatalog::new();
    catalog.register_singleton::<Seed, _>(Vec::new(), || Seed(5));
    catalog.register_async_singleton::<DepA, _>(|| {
        Box::pin(async { Err(RuntimeError::QueueFull) })
    });
    let _ = catalog.resolve_strict::<Seed>().expect("seed built");
    let _ = catalog.try_resolve_async::<DepA>().await.expect_err("dep_a fails");

    let vitals = catalog.provider_vitals();
    let seed = vitals.iter().find(|entry| entry.name.ends_with("::Seed")).expect("seed vitals");
    assert_eq!((seed.constructs, seed.errors), (1, 0));
    assert!(seed.latest_failure.is_none());
    let dep = vitals.iter().find(|entry| entry.name.ends_with("::DepA")).expect("dep_a vitals");
    assert_eq!((dep.constructs, dep.errors), (0, 1));
    assert!(dep.latest_failure.is_some());
}

#[test]
fn module_graph_boot_order_rejects_missing_dependency() {
    let mut graph = ModuleGraph::new();
    graph.add_module("api", vec!["unregistered"]);
    assert_eq!(
        graph.boot_order().expect_err("missing dep must fail boot"),
        RuntimeError::ProviderNotFound
    );
}

#[tokio::test]
async fn build_eager_async_rolls_back_partial_singletons_on_failure() {
    let mut catalog = ProviderCatalog::new();
    let deferred_a = catalog.deferred_ref::<DepA>();
    let built_a = Arc::new(AtomicUsize::new(0));
    let built_a_clone = Arc::clone(&built_a);
    catalog
        .register_async_eager::<DepA, _>(Vec::new(), move || {
            let counter = Arc::clone(&built_a_clone);
            Box::pin(async move {
                counter.fetch_add(1, Ordering::AcqRel);
                Ok(DepA(1))
            })
        })
        .expect("register DepA");
    catalog
        .register_async_eager::<DepB, _>(vec![TypeId::of::<DepA>()], || {
            Box::pin(async { Err(RuntimeError::QueueFull) })
        })
        .expect("register DepB");

    assert_eq!(
        catalog.build_eager_async().await.expect_err("DepB failure triggers rollback"),
        RuntimeError::QueueFull
    );
    assert_eq!(built_a.load(Ordering::Acquire), 1);
    assert!(deferred_a.get().is_none(), "rolled-back singleton must not publish DeferredRef");
    let dep_a_inv = catalog
        .inventory()
        .into_iter()
        .find(|entry| entry.name.ends_with("::DepA"))
        .expect("DepA listed");
    assert!(!dep_a_inv.cached, "DepA cache must be cleared on rollback");
}

#[test]
fn build_eager_rejects_orphan_deferred_ref_and_missing_declared_dependency() {
    let mut orphan = ProviderCatalog::new();
    let slot = orphan.deferred_ref::<Missing>();
    assert_eq!(
        orphan.build_eager().expect_err("orphan deferred slot rejected"),
        RuntimeError::ProviderNotFound
    );
    assert!(slot.get().is_none(), "failed orphan slot never becomes ready");

    let mut phantom = ProviderCatalog::new();
    phantom
        .register_eager::<Seed, _>(vec![TypeId::of::<Missing>()], || Seed(1))
        .expect("register with phantom dep");
    assert_eq!(
        phantom.build_eager().expect_err("phantom declared dependency rejected"),
        RuntimeError::ProviderNotFound
    );
}

#[test]
fn module_graph_try_add_module_rejects_duplicates() {
    let mut graph = ModuleGraph::new();
    graph.try_add_module("core", Vec::new()).expect("first module ok");
    assert_eq!(
        graph.try_add_module("core", Vec::new()).expect_err("duplicate rejected"),
        RuntimeError::ProviderAlreadyRegistered
    );
}

#[test]
fn component_registry_try_register_rejects_duplicate_without_panic() {
    let mut registry = ComponentRegistry::new();
    registry.try_register(Arc::new(NoopComponent("worker"))).expect("first ok");
    let err = registry
        .try_register(Arc::new(NoopComponent("worker")))
        .expect_err("duplicate returns Err");
    assert_eq!(err.kind(), ErrorKind::Conflict);
    assert_eq!(err.code(), "SVC_DUPLICATE");
}
