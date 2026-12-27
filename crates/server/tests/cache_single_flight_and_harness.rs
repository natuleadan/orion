//! Behavioral integration tests for response-cache single-flight coalescing,
//! typed harness JSON/request validation, isolated module compile and Drop cleanup.

#![cfg(feature = "resilience")]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use orion_contracts::{
    BoxFuture, CacheStore, CallContext, CancellationToken, CorrelationId, DomainError,
    OperationCall, OperationInvoker, OperationOutput, ProjectionRole, ReadConsistency,
    TenantScope, Uuid,
};
use orion_harness::{FromJsonValue, HarnessRequest, TestHarness, HarnessModulePlan, ToJsonValue}; use orion_server::{InvocationInterceptor, Pipeline, PipelineRequest, ResponseCache};
use orion_runtime::InMemoryCacheStore;
use tokio::sync::Barrier;

#[derive(Debug)]
struct SlowCountingInvoker {
    calls: AtomicUsize,
    entered: Barrier,
}

impl OperationInvoker for SlowCountingInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                // Hold the leader briefly until a second request is guaranteed to
                // have queued onto the single-flight channel.
                let _ = tokio::time::timeout(Duration::from_millis(80), self.entered.wait()).await;
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
            Ok(OperationOutput {
                status: 200,
                payload: call.payload,
                metadata: BTreeMap::from([
                    (String::from("content-type"), String::from("application/json")),
                    (String::from("cache-control"), String::from("max-age=60")),
                ]),
            })
        })
    }
}

#[tokio::test]
async fn response_cache_single_flight_coalesces_concurrent_cold_misses() {
    let store: Arc<dyn CacheStore> = Arc::new(InMemoryCacheStore::new());
    let cache = Arc::new(ResponseCache::new(store, 60_000, String::from("orders:list")));
    let invoker = Arc::new(SlowCountingInvoker {
        calls: AtomicUsize::new(0),
        entered: Barrier::new(2),
    });

    let mut handles = Vec::new();
    for idx in 0..8_usize {
        let inner = Arc::clone(&cache);
        let interceptor: Arc<dyn InvocationInterceptor> = inner;
        let invoker = Arc::clone(&invoker);
        handles.push(tokio::spawn(async move {
            let mut pipeline = Pipeline::new().with_interceptor(interceptor);
            let ctx = CallContext::new(
                TenantScope::Global,
                CorrelationId::new(Uuid::from_bytes([1; 16])),
                CancellationToken::new(),
                ReadConsistency::Primary,
                ProjectionRole::Public,
            );
            let call = OperationCall {
                operation: String::from("orders.list"),
                payload: b"{}".to_vec(),
                metadata: BTreeMap::new(),
            };
            let headers = BTreeMap::new();
            if idx == 1 {
                tokio::time::sleep(Duration::from_millis(10)).await;
                let _ = invoker.entered.wait().await;
            } else if idx > 1 {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            let out = pipeline
                .invoke(PipelineRequest::new(&ctx, &call, invoker.as_ref(), &headers, "GET", "/orders"))
                .await
                .expect("coalesced response");
            (out.status, out.payload)
        }));
    }

    for h in handles {
        let (status, payload) = h.await.expect("join");
        assert_eq!(status, 200, "all coalesced callers get 200");
        assert_eq!(payload, b"{}", "all callers get identical payload");
    }
    assert_eq!(invoker.calls.load(Ordering::SeqCst), 1, "single-flight invokes downstream handler once");
}

#[test]
fn typed_harness_json_and_deferred_request_validation_behave_without_serde() {
    let harness = TestHarness::new();
    let req_payload = BTreeMap::from([
        (String::from("order"), String::from("ord-9")),
        (String::from("kind"), String::from("priority")),
    ]);
    let reply = HarnessRequest::new(&harness, "POST", "/orders")
        .query_pairs(&[("page", "1"), ("tag", "a&b")])
        .json_body(&req_payload)
        .send(|method, path, body, headers| {
            assert_eq!(method, "POST", "method preserved");
            assert_eq!(path, "/orders?page=1&tag=a%26b", "query pairs encoded cleanly");
            assert_eq!(headers.get("content-type").map(String::as_str), Some("application/json"));
            orion_harness::HarnessResponse {
                status: 201,
                headers: BTreeMap::new(),
                body: body.to_vec(),
            }
        })
        .expect("valid request dispatches");
    let decoded: BTreeMap<String, String> = reply.body_as_json().expect("typed decode");
    assert_eq!(decoded, req_payload, "typed roundtrip matches");
    reply.json_body_typed_matches(&req_payload).expect("typed equality");

    let empty_err = HarnessRequest::new(&harness, "GET", "/orders")
        .query_pairs(&[("", "v")])
        .send(|_, _, _, _| unreachable!("must fail before handler"))
        .expect_err("empty query key deferred error");
    assert_eq!(empty_err.code(), "HARNESS_REQUEST_INVALID");

    let crlf_err = HarnessRequest::new(&harness, "GET", "/orders")
        .header("x-bad", "val\r\ninjected")
        .send(|_, _, _, _| unreachable!("must fail before handler"))
        .expect_err("crlf header deferred error");
    assert_eq!(crlf_err.code(), "HARNESS_REQUEST_INVALID");

    let poisoned = HarnessRequest::new(&harness, "GET", "/orders")
        .query_pairs(&[("", "v")])
        .header("x-bad", "a\r\nb")
        .query_param("", "ignored");
    assert!(poisoned.headers().is_empty(), "invalid header never leaks into map after earlier error");
    assert_eq!(poisoned.path(), "/orders", "empty query_param never mutates path");
    assert_eq!(
        poisoned
            .send(|_, _, _, _| unreachable!("must fail before handler"))
            .expect_err("first deferred error preserved")
            .code(),
        "HARNESS_REQUEST_INVALID"
    );

    let bad_query_param = HarnessRequest::new(&harness, "GET", "/orders").query_param("", "v");
    assert_eq!(bad_query_param.path(), "/orders");
    assert_eq!(
        bad_query_param
            .send(|_, _, _, _| unreachable!("must fail before handler"))
            .expect_err("empty query_param reports invalid")
            .code(),
        "HARNESS_REQUEST_INVALID"
    );

    // Verify ToJsonValue / FromJsonValue trait impls on primitives too.
    let val = vec![10_i64, 20].to_json();
    let parsed: Vec<i64> = Vec::<i64>::from_json(&val).expect("vec i64");
    assert_eq!(parsed, vec![10, 20], "primitive list roundtrip");
}

struct DropGuard(Arc<AtomicBool>);
impl Drop for DropGuard {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

#[tokio::test]
async fn isolated_module_compiler_builds_eager_and_harness_drop_aborts_leaked_tasks() {
    let eager_built = Arc::new(AtomicUsize::new(0));
    let eager_ref = Arc::clone(&eager_built);

    let mut compiled = HarnessModulePlan::new()
        .add_module("orders", vec!["core"])
        .add_module("core", vec![])
        .register_eager(vec![], move || {
            eager_ref.fetch_add(1, Ordering::SeqCst);
            String::from("ready-config")
        })
        .assemble()
        .expect("module compiles cleanly");

    assert_eq!(compiled.boot_order(), &["core", "orders"], "topological boot order exposed");
    assert_eq!(compiled.wiring().begin_shutdown(), Some(vec!["orders", "core"]), "graph accessible");
    assert_eq!(compiled.eager_built(), 1, "eager singleton initialized on compile");
    assert_eq!(eager_built.load(Ordering::SeqCst), 1, "eager factory ran");
    assert_eq!(compiled.resolve::<String>().expect("resolved").as_str(), "ready-config");

    let leaked_finished = Arc::new(AtomicBool::new(false));
    let mut rx = compiled.harness().subscribe_shutdown();
    let guard_flag = Arc::clone(&leaked_finished);
    compiled.harness_mut().spawn_tracked(async move {
        let _guard = DropGuard(guard_flag);
        std::future::pending::<()>().await;
    });
    tokio::task::yield_now().await;
    drop(compiled);
    assert!(*rx.borrow_and_update(), "drop broadcasts shutdown signal");
    for _ in 0..40 {
        if leaked_finished.load(Ordering::Acquire) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(leaked_finished.load(Ordering::Acquire), "dropping harness aborts pending tasks");
}

#[derive(Debug, Default)]
struct CountingCacheStore {
    inner: InMemoryCacheStore,
    sets: AtomicUsize,
}

impl CacheStore for CountingCacheStore {
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, DomainError>> {
        self.inner.get(key)
    }

    fn set<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
        ttl_ms: u64,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        self.sets.fetch_add(1, Ordering::SeqCst);
        self.inner.set(key, value, ttl_ms)
    }

    fn remove_by_prefix<'a>(&'a self, prefix: &'a str) -> BoxFuture<'a, Result<u64, DomainError>> {
        self.inner.remove_by_prefix(prefix)
    }
}

#[derive(Debug)]
struct HangingOnFirstInvoker {
    calls: AtomicUsize,
}

impl OperationInvoker for HangingOnFirstInvoker {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                std::future::pending::<()>().await;
            }
            Ok(OperationOutput {
                status: 200,
                payload: call.payload,
                metadata: BTreeMap::from([(String::from("cache-control"), String::from("max-age=60"))]),
            })
        })
    }
}

#[tokio::test]
async fn response_cache_hits_skip_redundant_writes_and_evicts_cancelled_leaders() {
    let counting = Arc::new(CountingCacheStore::default());
    let counting_store = Arc::clone(&counting);
    let store: Arc<dyn CacheStore> = counting_store;
    let cache = Arc::new(ResponseCache::new(store, 60_000, String::from("orders:hit")));
    let invoker = Arc::new(SlowCountingInvoker {
        calls: AtomicUsize::new(0),
        entered: Barrier::new(2),
    });

    let ctx = CallContext::new(
        TenantScope::Global,
        CorrelationId::new(Uuid::from_bytes([2; 16])),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Public,
    );
    let call = OperationCall {
        operation: String::from("orders.hit"),
        payload: b"ok".to_vec(),
        metadata: BTreeMap::new(),
    };
    let headers = BTreeMap::new();
    let cache_interceptor = Arc::clone(&cache);
    let interceptor: Arc<dyn InvocationInterceptor> = cache_interceptor;

    let first = Pipeline::new()
        .with_interceptor(Arc::clone(&interceptor))
        .invoke(PipelineRequest::new(&ctx, &call, invoker.as_ref(), &headers, "GET", "/orders/hit"))
        .await
        .expect("miss fills store");
    assert_eq!(first.status, 200);

    let hit = Pipeline::new()
        .with_interceptor(interceptor)
        .invoke(PipelineRequest::new(&ctx, &call, invoker.as_ref(), &headers, "GET", "/orders/hit"))
        .await
        .expect("hit short circuits");
    assert_eq!(hit.status, 200);
    assert_eq!(counting.sets.load(Ordering::SeqCst), 1, "cache hits must not rewrite the store");

    let stale_store: Arc<dyn CacheStore> = Arc::new(InMemoryCacheStore::new());
    let stale_cache = Arc::new(
        ResponseCache::new(stale_store, 60_000, String::from("orders:stale"))
            .with_coalesce_timeout_ms(120),
    );
    let stale_interceptor: Arc<dyn InvocationInterceptor> = stale_cache;
    let hang_invoker = Arc::new(HangingOnFirstInvoker { calls: AtomicUsize::new(0) });
    let mut pipeline_a = Pipeline::new().with_interceptor(Arc::clone(&stale_interceptor));
    let _ = tokio::time::timeout(
        Duration::from_millis(15),
        pipeline_a.invoke(PipelineRequest::new(&ctx, &call, hang_invoker.as_ref(), &headers, "GET", "/orders/stale")),
    )
    .await;

    tokio::time::sleep(Duration::from_millis(135)).await;
    let started = std::time::Instant::now();
    let recovered = Pipeline::new()
        .with_interceptor(stale_interceptor)
        .invoke(PipelineRequest::new(&ctx, &call, hang_invoker.as_ref(), &headers, "GET", "/orders/stale"))
        .await
        .expect("stale leader evicted immediately");
    assert_eq!(recovered.status, 200);
    assert!(
        started.elapsed() < Duration::from_millis(80),
        "stale leader must be evicted without sleeping another coalesce window ({:?})",
        started.elapsed()
    );
    assert_eq!(hang_invoker.calls.load(Ordering::SeqCst), 2, "second caller executed after eviction");

}

#[derive(Debug)]
struct CountingInvoker {
    calls: AtomicUsize,
}

impl OperationInvoker for CountingInvoker {
    fn invoke<'a>(&'a self, _ctx: &'a CallContext, call: OperationCall) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(OperationOutput {
                status: 200,
                payload: call.payload,
                metadata: BTreeMap::from([
                    (String::from("content-type"), String::from("application/json")),
                    (String::from("cache-control"), String::from("max-age=60")),
                ]),
            })
        })
    }

    fn route_matches(&self, _method: &str, target: &str) -> bool {
        target.starts_with("/orders")
    }
}

#[derive(Debug)]
struct CountingInterceptor {
    befores: Arc<AtomicUsize>,
}

impl InvocationInterceptor for CountingInterceptor {
    fn before<'a>(&'a self, _ctx: &'a CallContext, _call: &'a OperationCall, _headers: &'a BTreeMap<String, String>) -> BoxFuture<'a, Result<orion_server::InterceptDecision, DomainError>> {
        Box::pin(async move {
            self.befores.fetch_add(1, Ordering::SeqCst);
            Ok(orion_server::InterceptDecision::Continue)
        })
    }
}

fn pipeline_ctx() -> CallContext {
    CallContext::new(TenantScope::Global, CorrelationId::new(Uuid::from_bytes([7; 16])), CancellationToken::new(), ReadConsistency::Primary, ProjectionRole::Public)
}

fn pipeline_call(operation: &str) -> OperationCall {
    OperationCall { operation: String::from(operation), payload: b"{}".to_vec(), metadata: BTreeMap::new() }
}

#[tokio::test]
async fn cache_age_max_bytes_and_conditional_invalidation_behave() {
    let store: Arc<dyn CacheStore> = Arc::new(InMemoryCacheStore::new());
    let cache = ResponseCache::new(Arc::clone(&store), 60_000, String::from("orders:list"));
    let invoker = Arc::new(CountingInvoker { calls: AtomicUsize::new(0) });
    let cache_arc: Arc<dyn InvocationInterceptor> = Arc::new(cache);
    let ctx = pipeline_ctx();

    let mut first_pipe = Pipeline::new().with_interceptor(Arc::clone(&cache_arc));
    let _ = first_pipe.invoke(PipelineRequest::new(&ctx, &pipeline_call("orders.list"), invoker.as_ref(), &BTreeMap::new(), "GET", "/orders")).await.expect("first");
    let mut second_pipe = Pipeline::new().with_interceptor(Arc::clone(&cache_arc));
    let hit = second_pipe.invoke(PipelineRequest::new(&ctx, &pipeline_call("orders.list"), invoker.as_ref(), &BTreeMap::new(), "GET", "/orders")).await.expect("hit");
    assert_eq!(invoker.calls.load(Ordering::SeqCst), 1, "second call served from cache");
    assert!(hit.metadata.contains_key("age"), "Age emitted on hit: {:?}", hit.metadata);

    // MaxBytes: an undersized cap never stores.
    let tiny = ResponseCache::new(Arc::clone(&store), 60_000, String::from("tiny:list")).with_max_bytes(8);
    let tiny_arc: Arc<dyn InvocationInterceptor> = Arc::new(tiny);
    for _ in 0..2 {
        let mut pipe = Pipeline::new().with_interceptor(Arc::clone(&tiny_arc));
        let _ = pipe.invoke(PipelineRequest::new(&ctx, &pipeline_call("tiny.list"), invoker.as_ref(), &BTreeMap::new(), "GET", "/tiny")).await.expect("tiny serve");
    }
    assert_eq!(invoker.calls.load(Ordering::SeqCst), 3, "oversized entries are never stored");

    // Conditional invalidator: predicate true drops the prefix.
    let guarded = ResponseCache::new(Arc::clone(&store), 60_000, String::from("guarded:list"))
        .with_invalidation_predicate(|output| output.payload == b"{}");
    let guarded_arc: Arc<dyn InvocationInterceptor> = Arc::new(guarded);
    for _ in 0..2 {
        let mut pipe = Pipeline::new().with_interceptor(Arc::clone(&guarded_arc));
        let _ = pipe.invoke(PipelineRequest::new(&ctx, &pipeline_call("guarded.list"), invoker.as_ref(), &BTreeMap::new(), "GET", "/guarded")).await.expect("guarded serve");
    }
    assert_eq!(invoker.calls.load(Ordering::SeqCst), 5, "invalidated outputs are never stored");
}

#[tokio::test]
async fn bypass_unmatched_requests_skips_interceptors_except_preflight() {
    let befores = Arc::new(AtomicUsize::new(0));
    let interceptor: Arc<dyn InvocationInterceptor> = Arc::new(CountingInterceptor { befores: Arc::clone(&befores) });
    let invoker = Arc::new(CountingInvoker { calls: AtomicUsize::new(0) });
    let ctx = pipeline_ctx();

    let mut skipped = Pipeline::new().with_interceptor(Arc::clone(&interceptor)).with_bypass_unmatched_requests();
    let _ = skipped.invoke(PipelineRequest::new(&ctx, &pipeline_call("missing"), invoker.as_ref(), &BTreeMap::new(), "GET", "/nope")).await.expect("unmatched served");
    assert_eq!(befores.load(Ordering::SeqCst), 0, "interceptors bypassed for unmatched routes");

    let preflight_headers = BTreeMap::from([
        (String::from("origin"), String::from("https://example.invalid")),
        (String::from("access-control-request-method"), String::from("GET")),
    ]);
    let mut preflight_pipe = Pipeline::new().with_interceptor(Arc::clone(&interceptor)).with_bypass_unmatched_requests();
    let _ = preflight_pipe.invoke(PipelineRequest::new(&ctx, &pipeline_call("missing"), invoker.as_ref(), &preflight_headers, "OPTIONS", "/nope")).await.expect("preflight served");
    assert_eq!(befores.load(Ordering::SeqCst), 1, "CORS preflight exempt from skipping");
}

#[tokio::test]
async fn conditional_invalidation_fires_for_credentialed_mutations() {
    let store: Arc<dyn CacheStore> = Arc::new(InMemoryCacheStore::new());
    let cache = ResponseCache::new(Arc::clone(&store), 60_000, String::from("cred:list"))
        .with_invalidation_predicate(|output| output.payload == b"mutate");
    let cache_arc: Arc<dyn InvocationInterceptor> = Arc::new(cache);
    let invoker = Arc::new(CountingInvoker { calls: AtomicUsize::new(0) });
    let ctx = pipeline_ctx();

    let mut first = Pipeline::new().with_interceptor(Arc::clone(&cache_arc));
    let _ = first.invoke(PipelineRequest::new(&ctx, &pipeline_call("cred.list"), invoker.as_ref(), &BTreeMap::new(), "GET", "/cred")).await.expect("store");
    let mut cached = Pipeline::new().with_interceptor(Arc::clone(&cache_arc));
    let _ = cached.invoke(PipelineRequest::new(&ctx, &pipeline_call("cred.list"), invoker.as_ref(), &BTreeMap::new(), "GET", "/cred")).await.expect("hit");
    assert_eq!(invoker.calls.load(Ordering::SeqCst), 1, "entry cached before mutation");

    // Authenticated mutation echoes the trigger payload; its
    // predicate must drop the prefix despite credentials.
    let mut mutate_call = pipeline_call("cred.list");
    mutate_call.payload = b"mutate".to_vec();
    let auth_headers = BTreeMap::from([(String::from("authorization"), String::from("Bearer token"))]);
    let mut mutation = Pipeline::new().with_interceptor(Arc::clone(&cache_arc));
    let _ = mutation.invoke(PipelineRequest::new(&ctx, &mutate_call, invoker.as_ref(), &auth_headers, "POST", "/cred")).await.expect("mutation");
    assert_eq!(invoker.calls.load(Ordering::SeqCst), 2, "credentialed mutation reached handler");

    let mut after = Pipeline::new().with_interceptor(Arc::clone(&cache_arc));
    let _ = after.invoke(PipelineRequest::new(&ctx, &pipeline_call("cred.list"), invoker.as_ref(), &BTreeMap::new(), "GET", "/cred")).await.expect("refill");
    assert_eq!(invoker.calls.load(Ordering::SeqCst), 3, "credentialed invalidation dropped the cached entry");
}

