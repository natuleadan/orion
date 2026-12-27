//! Response cache generation and corrupt-entry eviction contracts.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use orion_contracts::{
    BoxFuture, CacheStore, CallContext, CancellationToken, CorrelationId, DomainError,
    OperationCall, OperationOutput, ProjectionRole, ReadConsistency, TenantScope, Uuid,
};
use orion_server::ResponseCache;
use orion_server::interceptor::{InvocationInterceptor, InterceptDecision};

#[derive(Debug, Default)]
struct FakeStore {
    entries: Mutex<BTreeMap<String, Vec<u8>>>,
}

impl CacheStore for FakeStore {
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, DomainError>> {
        Box::pin(async move { Ok(self.entries.lock().expect("entries lock").get(key).cloned()) })
    }

    fn set<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
        _ttl_ms: u64,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move {
            self.entries.lock().expect("entries lock").insert(String::from(key), value.to_vec());
            Ok(())
        })
    }

    fn remove_by_prefix<'a>(&'a self, prefix: &'a str) -> BoxFuture<'a, Result<u64, DomainError>> {
        Box::pin(async move {
            let mut guard = self.entries.lock().expect("entries lock");
            let before = guard.len();
            guard.retain(|key, _| !key.starts_with(prefix));
            Ok(u64::try_from(before.saturating_sub(guard.len())).unwrap_or(u64::MAX))
        })
    }
}

fn context() -> CallContext {
    CallContext::new(
        TenantScope::Global,
        CorrelationId::new(Uuid::from_bytes([5; 16])),
        CancellationToken::new(),
        ReadConsistency::Primary,
        ProjectionRole::Admin,
    )
}

fn call(payload: &[u8]) -> OperationCall {
    OperationCall {
        operation: String::from("orders.list"),
        payload: payload.to_vec(),
        metadata: BTreeMap::new(),
    }
}

fn run<F>(f: F)
where
    F: std::future::Future<Output = ()>,
{
    tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime").block_on(f);
}

fn outcome(payload: &[u8]) -> OperationOutput {
    OperationOutput {
        status: 200,
        payload: payload.to_vec(),
        metadata: BTreeMap::new(),
    }
}

#[test]
fn corrupt_eviction_targets_fixed_key_and_keeps_neighbors() {
    run(async {
        let headers = BTreeMap::new();
        let store = std::sync::Arc::new(FakeStore::default());
        let cache = ResponseCache::new(
            std::sync::Arc::<FakeStore>::clone(&store),
            60_000,
            String::from("orders:list"),
        );
        let ctx = context();
        let first = call(b"page=1");
        let second = call(b"page=2");
        let mut ok = Ok(outcome(b"one"));
        let _ = cache.before(&ctx, &first, &headers).await.expect("before first");
        cache.after(&ctx, &first, &headers, &mut ok).await.expect("store first");
        let first_key = store
            .entries
            .lock()
            .expect("entries")
            .keys()
            .next()
            .cloned()
            .expect("stored key");
        assert!(first_key.starts_with("orders:list|"));
        assert_eq!(first_key.len(), "orders:list|".len() + 64, "fixed prefix|sha256 shape");
        for value in store.entries.lock().expect("entries").values_mut() {
            if let Some(last) = value.last_mut() {
                *last ^= 0xFF;
            }
        }
        let mut ok2 = Ok(outcome(b"two"));
        let _ = cache.before(&ctx, &second, &headers).await.expect("before second");
        cache.after(&ctx, &second, &headers, &mut ok2).await.expect("store second");
        store
            .entries
            .lock()
            .expect("entries")
            .insert(String::from("orders:list2|neighbor"), b"foreign".to_vec());

        match cache.before(&ctx, &first, &headers).await.expect("corrupt falls through") {
            InterceptDecision::Continue => {}
            other => panic!("corrupt entry must miss, got {other:?}"),
        }
        assert_eq!(cache.corrupt_reads(), 1);
        {
            let entries = store.entries.lock().expect("entries");
            assert!(!entries.contains_key(&first_key), "corrupt key evicted");
            assert!(
                entries.contains_key("orders:list2|neighbor"),
                "neighbor route prefix survives exact-key eviction"
            );
        }
        match cache.before(&ctx, &second, &headers).await.expect("healthy neighbor") {
            InterceptDecision::ShortCircuit(output) => assert_eq!(output.payload, b"two"),
            other => panic!("healthy sibling key must survive corrupt eviction, got {other:?}"),
        }
    });
}

#[test]
fn invalidation_during_inflight_leader_discards_stale_publication() {
    run(async {
        let headers = BTreeMap::new();
        let store = std::sync::Arc::new(FakeStore::default());
        let cache = ResponseCache::new(
            std::sync::Arc::<FakeStore>::clone(&store),
            60_000,
            String::from("orders:list"),
        );
        let ctx = context();
        let get = call(b"page=1");
        match cache.before(&ctx, &get, &headers).await.expect("leader before") {
            InterceptDecision::Continue => {}
            other => panic!("cold miss expected, got {other:?}"),
        }
        assert_eq!(cache.invalidate_prefix().await.expect("invalidate"), 0);
        let mut stale = Ok(outcome(b"stale"));
        cache.after(&ctx, &get, &headers, &mut stale).await.expect("after");
        assert!(
            store.entries.lock().expect("entries").is_empty(),
            "leader invalidated while in flight must not publish"
        );
        match cache.before(&ctx, &get, &headers).await.expect("next leader") {
            InterceptDecision::Continue => {}
            other => panic!("must miss after discarded publication, got {other:?}"),
        }
        let mut fresh = Ok(outcome(b"fresh"));
        cache.after(&ctx, &get, &headers, &mut fresh).await.expect("publish fresh");
        match cache.before(&ctx, &get, &headers).await.expect("hit") {
            InterceptDecision::ShortCircuit(output) => assert_eq!(output.payload, b"fresh"),
            other => panic!("fresh publication must be served, got {other:?}"),
        }
    });
}


#[test]
fn invalidation_during_bypassed_read_blocks_publication() {
    run(async {
        let headers = BTreeMap::from([(
            String::from("Cache-Control"),
            String::from("no-cache"),
        )]);
        let store = Arc::new(FakeStore::default());
        let cache = ResponseCache::new(
            Arc::<FakeStore>::clone(&store),
            60_000,
            String::from("orders:list"),
        );
        let ctx = context();
        let get = call(b"page=1");
        match cache.before(&ctx, &get, &headers).await.expect("bypassed before") {
            InterceptDecision::Continue => {}
            other => panic!("no-cache bypasses read, got {other:?}"),
        }
        assert_eq!(cache.invalidate_prefix().await.expect("invalidate"), 0);
        let mut output = Ok(outcome(b"stale"));
        cache.after(&ctx, &get, &headers, &mut output).await.expect("after");
        assert!(
            store.entries.lock().expect("entries").is_empty(),
            "invalidation during handler blocks publication even when read was bypassed"
        );
    });
}

#[derive(Clone)]
struct GatedSetStore {
    inner: Arc<FakeStore>,
    gate: Arc<AtomicBool>,
    armed: Arc<AtomicBool>,
}

impl CacheStore for GatedSetStore {
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, DomainError>> {
        self.inner.get(key)
    }

    fn set<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
        ttl_ms: u64,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        let inner = Arc::clone(&self.inner);
        let gate = Arc::clone(&self.gate);
        let armed = Arc::clone(&self.armed);
        let key = key.to_owned();
        let value = value.to_vec();
        Box::pin(async move {
            armed.store(true, Ordering::SeqCst);
            std::future::poll_fn(move |_| {
                if gate.load(Ordering::SeqCst) {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;
            inner.set(&key, &value, ttl_ms).await
        })
    }

    fn remove_by_prefix<'a>(&'a self, prefix: &'a str) -> BoxFuture<'a, Result<u64, DomainError>> {
        self.inner.remove_by_prefix(prefix)
    }
}

#[test]
fn invalidation_during_store_set_evicts_raced_entry() {
    run(async {
        let headers = BTreeMap::new();
        let store = GatedSetStore {
            inner: Arc::new(FakeStore::default()),
            gate: Arc::new(AtomicBool::new(false)),
            armed: Arc::new(AtomicBool::new(false)),
        };
        let cache = ResponseCache::new(
            Arc::new(store.clone()),
            60_000,
            String::from("orders:list"),
        );
        let ctx = context();
        let get = call(b"page=1");
        match cache.before(&ctx, &get, &headers).await.expect("before") {
            InterceptDecision::Continue => {}
            other => panic!("cold miss expected, got {other:?}"),
        }
        let mut output = Ok(outcome(b"raced"));
        {
            let after_fut = cache.after(&ctx, &get, &headers, &mut output);
            let mut after_fut = core::pin::pin!(after_fut);
            let waker = Waker::noop();
            let mut cx = Context::from_waker(waker);
            assert!(after_fut.as_mut().poll(&mut cx).is_pending());
            assert!(store.armed.load(Ordering::SeqCst), "store set in flight");
            assert_eq!(cache.invalidate_prefix().await.expect("invalidate"), 0);
            store.gate.store(true, Ordering::SeqCst);
            match after_fut.as_mut().poll(&mut cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(err)) => panic!("after failed: {err:?}"),
                Poll::Pending => panic!("after must finish after release"),
            }
        }
        assert!(
            store.inner.entries.lock().expect("entries").is_empty(),
            "raced entry published during invalidation is evicted"
        );
    });
}
