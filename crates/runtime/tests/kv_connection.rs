//! KV connection port and degraded store adapters.

use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use orion_contracts::{
    BoxFuture, CacheStore, DomainError, ErrorKind, KvConnectionPort, RateLimitStore,
};
use orion_runtime::{InMemoryKvConnection, KvRateLimitAdapter};
#[cfg(feature = "cache")]
use orion_runtime::KvCacheAdapter;

fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = core::pin::pin!(future);
    let waker = Waker::noop();
    let mut context = Context::from_waker(waker);
    match future.as_mut().poll(&mut context) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("kv future must be immediately ready"),
    }
}

fn run<F: Future>(future: F) -> F::Output {
    block_on(future)
}

/// Connection that is always down.
#[derive(Debug)]
struct DownKv;

impl KvConnectionPort for DownKv {
    fn get<'a>(&'a self, _key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, DomainError>> {
        Box::pin(async {
            Err(DomainError::new(ErrorKind::Unavailable, "KV_DOWN", "connection refused"))
        })
    }

    fn set<'a>(
        &'a self,
        _key: &'a str,
        _value: &'a [u8],
        _ttl_ms: u64,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async {
            Err(DomainError::new(ErrorKind::Unavailable, "KV_DOWN", "connection refused"))
        })
    }

    fn delete<'a>(&'a self, _key: &'a str) -> BoxFuture<'a, Result<bool, DomainError>> {
        Box::pin(async {
            Err(DomainError::new(ErrorKind::Unavailable, "KV_DOWN", "connection refused"))
        })
    }

    fn incr<'a>(
        &'a self,
        _key: &'a str,
        _window_ms: u64,
    ) -> BoxFuture<'a, Result<u64, DomainError>> {
        Box::pin(async {
            Err(DomainError::new(ErrorKind::Unavailable, "KV_DOWN", "connection refused"))
        })
    }

    fn delete_prefix<'a>(
        &'a self,
        _prefix: &'a str,
    ) -> BoxFuture<'a, Result<u64, DomainError>> {
        Box::pin(async {
            Err(DomainError::new(ErrorKind::Unavailable, "KV_DOWN", "connection refused"))
        })
    }
}

#[test]
fn reference_connection_roundtrips_ttl_incr_and_prefix() {
    let kv = InMemoryKvConnection::new();
    run(kv.set("user:1", b"one", 0)).expect("set");
    run(kv.set("user:2", b"two", 0)).expect("set");
    run(kv.set("session:9", b"nine", 0)).expect("set");
    assert_eq!(run(kv.get("user:1")).expect("get").as_deref(), Some(b"one".as_slice()));
    assert_eq!(run(kv.get("nope")).expect("get"), None);

    // TTL: a 1ms entry expires almost immediately.
    run(kv.set("temp", b"t", 1)).expect("set ttl");
    std::thread::sleep(std::time::Duration::from_millis(10));
    assert_eq!(run(kv.get("temp")).expect("get"), None, "expired entries miss");

    // Counters increment within the window.
    assert_eq!(run(kv.incr("quota:a", 60_000)).expect("incr"), 1);
    assert_eq!(run(kv.incr("quota:a", 60_000)).expect("incr"), 2);
    assert_eq!(run(kv.incr("quota:a", 60_000)).expect("incr"), 3);

    // Batch read preserves order, misses included.
    let many = run(kv.get_many(&["user:2", "nope", "user:1"]))
    .expect("get_many");
    assert_eq!(many.len(), 3);
    assert_eq!(many[0].as_deref(), Some(b"two".as_slice()));
    assert!(many[1].is_none());
    assert_eq!(many[2].as_deref(), Some(b"one".as_slice()));

    // Prefix delete removes exactly the family.
    assert_eq!(run(kv.delete_prefix("user:")).expect("prefix"), 2);
    assert_eq!(run(kv.get("user:1")).expect("get"), None);
    assert_eq!(run(kv.get("session:9")).expect("get").as_deref(), Some(b"nine".as_slice()));

    assert!(run(kv.delete("session:9")).expect("delete"));
    assert!(!run(kv.delete("session:9")).expect("delete again"));
}

#[test]
fn reference_connection_enforces_value_and_entry_caps() {
    let kv = InMemoryKvConnection::with_limits(2, 4);
    let too_big = run(kv.set("big", b"12345", 0)).expect_err("oversized value");
    assert_eq!(too_big.code(), "KV_VALUE_TOO_LARGE");

    run(kv.set("a", b"1", 0)).expect("set a");
    run(kv.set("b", b"2", 0)).expect("set b");
    run(kv.set("c", b"3", 0)).expect("set c evicts oldest");
    assert_eq!(kv.len(), 2, "entry cap holds");
    assert_eq!(run(kv.get("a")).expect("get"), None, "oldest evicted");
    assert_eq!(run(kv.get("c")).expect("get").as_deref(), Some(b"3".as_slice()));
}

#[cfg(feature = "cache")]
#[test]
fn cache_adapter_degrades_to_local_fallback_without_fake_hits() {
    let adapter = KvCacheAdapter::with_local_fallback(Arc::new(DownKv));

    // Read on a down connection: honest miss, counted degradation.
    assert_eq!(run(adapter.get("anything")).expect("degraded get"), None);
    assert_eq!(adapter.degraded_ops(), 1);

    // Write lands in the fallback and reads back from it.
    run(adapter.set("k", b"local", 60_000)).expect("degraded set");
    assert_eq!(adapter.degraded_ops(), 2);
    assert_eq!(
        run(adapter.get("k")).expect("degraded get").as_deref(),
        Some(b"local".as_slice()),
        "fallback serves what the fallback stored"
    );

    // Batch goes through the same fallback.
    run(adapter.set("fam:1", b"x", 60_000)).expect("set fam:1");
    let many = run(adapter.get_many(&["k", "missing"])).expect("degraded get_many");
    assert_eq!(many[0].as_deref(), Some(b"local".as_slice()));
    assert!(many[1].is_none());
    // Prefix invalidation on a down connection: fallback purged,
    // error propagated for re-drive (never a fake remote count).
    let err = run(adapter.remove_by_prefix("fam:")).expect_err("degraded prefix propagates");
    assert_eq!(err.kind(), ErrorKind::Unavailable);
    assert_eq!(run(adapter.get("fam:1")).expect("get"), None, "fallback copy purged");
}

#[cfg(feature = "cache")]
#[test]
fn cache_adapter_happy_path_uses_the_connection() {
    let kv = Arc::new(InMemoryKvConnection::new());
    let adapter = KvCacheAdapter::with_local_fallback(Arc::<InMemoryKvConnection>::clone(&kv));
    run(adapter.set("shared", b"remote", 60_000)).expect("set");
    assert_eq!(adapter.degraded_ops(), 0, "no degradation on the happy path");
    assert_eq!(
        run(kv.get("shared")).expect("remote get").as_deref(),
        Some(b"remote".as_slice()),
        "value lives in the connection, not only the fallback"
    );
    assert_eq!(
        run(adapter.get("shared")).expect("get").as_deref(),
        Some(b"remote".as_slice())
    );
}

#[test]
fn rate_limit_adapter_never_reports_remote_success_on_error() {
    let adapter = KvRateLimitAdapter::with_local_fallback(Arc::new(DownKv));
    // Fallback enforces quota locally: counts climb locally.
    assert_eq!(run(adapter.increment("ip:1", 60_000)).expect("incr 1"), 1);
    assert_eq!(run(adapter.increment("ip:1", 60_000)).expect("incr 2"), 2);
    assert_eq!(run(adapter.increment("ip:1", 60_000)).expect("incr 3"), 3);
    assert_eq!(adapter.degraded_ops(), 3, "every fallback counted");

    let kv = Arc::new(InMemoryKvConnection::new());
    let live = KvRateLimitAdapter::with_local_fallback(kv);
    assert_eq!(run(live.increment("ip:2", 60_000)).expect("remote incr"), 1);
    assert_eq!(run(live.increment("ip:2", 60_000)).expect("remote incr"), 2);
    assert_eq!(live.degraded_ops(), 0);
}

#[cfg(feature = "cache")]
#[test]
fn default_get_many_on_cache_store_delegates_in_order() {
    // InMemoryCacheStore does not override get_many: the trait default
    // must preserve order and misses.
    let store = orion_runtime::InMemoryCacheStore::new();
    run(store.set("a", b"1", 60_000)).expect("set a");
    run(store.set("c", b"3", 60_000)).expect("set c");
    let many = run(store.get_many(&["c", "b", "a"])).expect("get_many default");
    assert_eq!(many[0].as_deref(), Some(b"3".as_slice()));
    assert!(many[1].is_none());
    assert_eq!(many[2].as_deref(), Some(b"1".as_slice()));
}


#[cfg(feature = "cache")]
#[test]
fn cache_adapter_ttl_zero_never_persists_anywhere() {
    let kv = Arc::new(InMemoryKvConnection::new());
    let adapter = KvCacheAdapter::with_local_fallback(Arc::<InMemoryKvConnection>::clone(&kv));
    run(adapter.set("zero", b"v", 0)).expect("zero-ttl set");
    assert_eq!(run(adapter.get("zero")).expect("get"), None, "ttl 0 expires immediately");
    assert_eq!(
        run(kv.get("zero")).expect("remote get"),
        None,
        "ttl 0 must not persist through the connection port"
    );
}

/// Toggleable connection fake for flap sequences.
#[derive(Debug)]
struct ToggleKv {
    inner: InMemoryKvConnection,
    down: std::sync::atomic::AtomicBool,
}

impl ToggleKv {
    fn new() -> Arc<Self> {
        Arc::new(Self { inner: InMemoryKvConnection::new(), down: std::sync::atomic::AtomicBool::new(true) })
    }

    fn go_down(&self) {
        self.down.store(true, std::sync::atomic::Ordering::Relaxed);
    }

    fn come_up(&self) {
        self.down.store(false, std::sync::atomic::Ordering::Relaxed);
    }

    fn gate<T>(&self, value: T) -> Result<T, DomainError> {
        if self.down.load(std::sync::atomic::Ordering::Relaxed) {
            Err(DomainError::new(ErrorKind::Unavailable, "KV_DOWN", "connection refused"))
        } else {
            Ok(value)
        }
    }
}

impl KvConnectionPort for ToggleKv {
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, DomainError>> {
        Box::pin(async move {
            self.gate(())?;
            run(self.inner.get(key))
        })
    }

    fn set<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
        ttl_ms: u64,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move {
            self.gate(())?;
            run(self.inner.set(key, value, ttl_ms))
        })
    }

    fn delete<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<bool, DomainError>> {
        Box::pin(async move {
            self.gate(())?;
            run(self.inner.delete(key))
        })
    }

    fn incr<'a>(
        &'a self,
        key: &'a str,
        window_ms: u64,
    ) -> BoxFuture<'a, Result<u64, DomainError>> {
        Box::pin(async move {
            self.gate(())?;
            run(self.inner.incr(key, window_ms))
        })
    }

    fn delete_prefix<'a>(
        &'a self,
        prefix: &'a str,
    ) -> BoxFuture<'a, Result<u64, DomainError>> {
        Box::pin(async move {
            self.gate(())?;
            run(self.inner.delete_prefix(prefix))
        })
    }
}

#[cfg(feature = "cache")]
#[test]
fn fallback_ghost_never_resurrects_after_recovery() {
    let kv = ToggleKv::new();
    let kv_dyn: Arc<dyn KvConnectionPort> = Arc::<ToggleKv>::clone(&kv);
    let adapter = KvCacheAdapter::with_local_fallback(kv_dyn);

    // Down: v1 lands in the fallback only.
    run(adapter.set("ghost", b"v1", 60_000)).expect("degraded set v1");
    // Up: v2 lands remotely and supersedes the fallback copy.
    kv.come_up();
    run(adapter.set("ghost", b"v2", 60_000)).expect("remote set v2");
    // Down again: v1 must NOT resurrect; the fallback was superseded.
    kv.go_down();
    assert_eq!(
        run(adapter.get("ghost")).expect("degraded get"),
        None,
        "stale fallback copy was superseded by the remote write"
    );

    // Invalidation while up purges both layers.
    kv.come_up();
    run(adapter.set("fam:1", b"x", 60_000)).expect("remote fam");
    assert_eq!(run(adapter.remove_by_prefix("fam:")).expect("invalidate"), 1);
    kv.go_down();
    run(adapter.set("fam:2", b"y", 60_000)).expect("degraded fam:2");
    kv.come_up();
    assert_eq!(run(adapter.remove_by_prefix("fam:")).expect("invalidate 2"), 1);
    kv.go_down();
    assert_eq!(run(adapter.get("fam:2")).expect("get"), None, "invalidated copy stays gone");
}

#[cfg(feature = "cache")]
#[test]
fn permanent_connection_errors_propagate_without_degrading() {
    #[derive(Debug)]
    struct BadInputKv;
    impl KvConnectionPort for BadInputKv {
        fn get<'a>(&'a self, _key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, DomainError>> {
            Box::pin(async {
                Err(DomainError::new(ErrorKind::InvalidInput, "KV_BAD_REQUEST", "bad request"))
            })
        }
        fn set<'a>(
            &'a self,
            _key: &'a str,
            _value: &'a [u8],
            _ttl_ms: u64,
        ) -> BoxFuture<'a, Result<(), DomainError>> {
            Box::pin(async {
                Err(DomainError::new(ErrorKind::InvalidInput, "KV_VALUE_TOO_LARGE", "too large"))
            })
        }
        fn delete<'a>(&'a self, _key: &'a str) -> BoxFuture<'a, Result<bool, DomainError>> {
            Box::pin(async {
                Err(DomainError::new(ErrorKind::InvalidInput, "KV_BAD_REQUEST", "bad request"))
            })
        }
        fn incr<'a>(
            &'a self,
            _key: &'a str,
            _window_ms: u64,
        ) -> BoxFuture<'a, Result<u64, DomainError>> {
            Box::pin(async {
                Err(DomainError::new(ErrorKind::InvalidInput, "KV_BAD_REQUEST", "bad request"))
            })
        }
        fn delete_prefix<'a>(
            &'a self,
            _prefix: &'a str,
        ) -> BoxFuture<'a, Result<u64, DomainError>> {
            Box::pin(async {
                Err(DomainError::new(ErrorKind::InvalidInput, "KV_BAD_REQUEST", "bad request"))
            })
        }
    }

    let adapter = KvCacheAdapter::with_local_fallback(Arc::new(BadInputKv));
    let err = run(adapter.set("k", b"12345", 60_000)).expect_err("permanent set error");
    assert_eq!(err.code(), "KV_VALUE_TOO_LARGE");
    assert_eq!(adapter.degraded_ops(), 0, "permanent errors never degrade");
    let err = run(adapter.get("k")).expect_err("permanent get error");
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    assert_eq!(adapter.degraded_ops(), 0);

    let limited = KvCacheAdapter::with_local_fallback(Arc::new(
        InMemoryKvConnection::with_limits(10_000, 4),
    ));
    let err = run(limited.set("big", b"12345", 60_000)).expect_err("value cap");
    assert_eq!(err.code(), "KV_VALUE_TOO_LARGE", "cap rejection is not absorbed by fallback");
    assert_eq!(limited.degraded_ops(), 0);
    assert_eq!(run(limited.get("big")).expect("get"), None, "nothing was stored anywhere");
}

#[test]
fn churn_never_evicts_the_wrong_live_key_and_counters_are_capped() {
    let kv = InMemoryKvConnection::with_limits(2, 64);
    run(kv.set("a", b"1", 0)).expect("set a");
    run(kv.set("b", b"2", 0)).expect("set b");
    run(kv.delete("a")).expect("delete a");
    run(kv.set("a", b"1b", 0)).expect("re-set a");
    run(kv.set("c", b"3", 0)).expect("set c");
    assert_eq!(kv.len(), 2);
    assert_eq!(run(kv.get("b")).expect("get b"), None, "oldest-live evicted, not stale-duplicate victim");
    assert_eq!(run(kv.get("a")).expect("get a").as_deref(), Some(b"1b".as_slice()));

    let kv = InMemoryKvConnection::with_limits(2, 64);
    assert_eq!(run(kv.incr("x", 60_000)).expect("incr x"), 1);
    assert_eq!(run(kv.incr("y", 60_000)).expect("incr y"), 1);
    assert_eq!(run(kv.incr("z", 60_000)).expect("incr z"), 1);
    assert_eq!(run(kv.incr("x", 60_000)).expect("incr x again"), 1, "oldest counter evicted and restarted");
    assert_eq!(run(kv.incr("z", 60_000)).expect("incr z again"), 2, "surviving counter keeps its count");
}

#[test]
fn down_connection_surfaces_typed_error_at_the_port() {
    let kv = DownKv;
    let err = run(kv.get("x")).expect_err("down connection");
    assert_eq!(err.code(), "KV_DOWN");
    assert_eq!(err.kind(), ErrorKind::Unavailable);
}
