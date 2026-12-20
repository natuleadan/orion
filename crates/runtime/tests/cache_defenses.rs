//! Assertions for HTTP cache defense behavior.
//!
//! Defense checks for the HTTP cache: each path is driven through the public
//! API, with indirect state observed via counters, `CacheRead`, the
//! existing `Debug::pending_dels` field, and cloned store handles.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use orion_contracts::test_util::Xoshiro256StarStar;
use orion_contracts::{
    BoxFuture, CacheStore, Clock, DomainError, ErrorKind, PubSubPort, Timestamp,
};
use orion_runtime::{
    CacheRead, HttpCacheKey, HttpCacheMetadata, InMemoryCacheStore, TieredCache,
    cache_read_bypassed, effective_cache_ttl_ms, is_cacheable_status, is_http_response_cacheable,
    parse_cache_control, vary_blocks_storage,
};

fn poll_ready<F: core::future::Future>(fut: F) -> F::Output {
    let mut pinned = core::pin::pin!(fut);
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    let std::task::Poll::Ready(out) = pinned.as_mut().poll(&mut cx) else {
        panic!("expected ready future");
    };
    out
}

#[derive(Debug)]
struct SyncClock(u64);

impl Clock for SyncClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_unix_millis(i64::try_from(self.0).unwrap_or(i64::MAX))
    }
}

struct FakeL2 {
    inner: InMemoryCacheStore,
    fail_get: Arc<AtomicBool>,
    get_calls: Arc<AtomicUsize>,
    fail_remove: Arc<AtomicBool>,
    remove_calls: Arc<AtomicUsize>,
}

impl FakeL2 {
    fn new(clock: Arc<dyn Clock + Send + Sync>) -> Self {
        Self {
            inner: InMemoryCacheStore::with_clock(clock, 128),
            fail_get: Arc::new(AtomicBool::new(false)),
            get_calls: Arc::new(AtomicUsize::new(0)),
            fail_remove: Arc::new(AtomicBool::new(false)),
            remove_calls: Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl CacheStore for FakeL2 {
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, DomainError>> {
        self.get_calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_get.load(Ordering::SeqCst) {
            return Box::pin(async {
                Err(DomainError::new(ErrorKind::Unavailable, "CACHE_L2", "l2 down"))
            });
        }
        let out = self.inner.get_sync(key);
        Box::pin(async move { out })
    }

    fn set<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
        ttl_ms: u64,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        let out = self.inner.set_sync(key, value, ttl_ms);
        Box::pin(async move { out })
    }

    fn remove_by_prefix<'a>(&'a self, prefix: &'a str) -> BoxFuture<'a, Result<u64, DomainError>> {
        self.remove_calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_remove.load(Ordering::SeqCst) {
            return Box::pin(async {
                Err(DomainError::new(ErrorKind::Unavailable, "CACHE_L2", "del failed"))
            });
        }
        let out = self.inner.remove_by_prefix_sync(prefix);
        Box::pin(async move { out })
    }
}

#[derive(Default)]
struct RecordingPubSub {
    calls: Mutex<Vec<(String, Vec<u8>)>>,
}

impl PubSubPort for RecordingPubSub {
    fn publish<'a>(
        &'a self,
        topic: &'a str,
        payload: &'a [u8],
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        self.calls
            .lock()
            .expect("pubsub log")
            .push((topic.to_owned(), payload.to_vec()));
        Box::pin(async { Ok(()) })
    }
}

#[test]
fn response_cacheability_and_composite_key_cover_every_guard() {
    assert_eq!(
        HttpCacheKey::composite("t1", "json", "public", "page=1"),
        "t1|json|public|page=1",
        "composite key must carry all four fields"
    );
    assert_ne!(
        HttpCacheKey::composite("t2", "json", "public", "page=1"),
        HttpCacheKey::composite("t1", "json", "public", "page=1"),
        "tenants must not collide"
    );
    assert_ne!(
        HttpCacheKey::composite("t1", "json", "admin", "page=1"),
        HttpCacheKey::composite("t1", "json", "public", "page=1"),
        "projection roles must not collide"
    );
    let cases: [(HttpCacheMetadata<'_>, bool); 8] = [
        (
            HttpCacheMetadata {
                has_authorization: true,
                has_set_cookie: false,
                cache_control: "public, max-age=60",
                status: 200,
            },
            false,
        ),
        (
            HttpCacheMetadata {
                has_authorization: false,
                has_set_cookie: true,
                cache_control: "public, max-age=60",
                status: 200,
            },
            false,
        ),
        (
            HttpCacheMetadata {
                has_authorization: false,
                has_set_cookie: false,
                cache_control: "no-store",
                status: 200,
            },
            false,
        ),
        (
            HttpCacheMetadata {
                has_authorization: false,
                has_set_cookie: false,
                cache_control: "No-Store",
                status: 200,
            },
            false,
        ),
        (
            HttpCacheMetadata {
                has_authorization: false,
                has_set_cookie: false,
                cache_control: "private, max-age=60",
                status: 200,
            },
            false,
        ),
        (
            HttpCacheMetadata {
                has_authorization: false,
                has_set_cookie: false,
                cache_control: "public",
                status: 404,
            },
            false,
        ),
        (
            HttpCacheMetadata {
                has_authorization: false,
                has_set_cookie: false,
                cache_control: "public",
                status: 503,
            },
            false,
        ),
        (
            HttpCacheMetadata {
                has_authorization: false,
                has_set_cookie: false,
                cache_control: "public",
                status: 304,
            },
            true,
        ),
    ];
    for (index, (meta, expected)) in cases.into_iter().enumerate() {
        assert_eq!(
            is_http_response_cacheable(meta),
            expected,
            "cacheability case {index}"
        );
    }
}

#[test]
fn open_l2_breaker_keeps_l1_hot_and_fails_fast() {
    let clock: Arc<dyn Clock + Send + Sync> = Arc::new(SyncClock(1_000));
    let l1 = InMemoryCacheStore::with_clock(Arc::clone(&clock), 128);
    let l2 = FakeL2::new(clock);
    l2.fail_get.store(true, Ordering::SeqCst);
    let calls = Arc::clone(&l2.get_calls);
    let mut cache = TieredCache::with_l2(l1, l2, 2);
    let mut entropy = Xoshiro256StarStar::from_env_or_default(0xCA00_0002);

    for key in ["cold-a", "cold-b", "cold-c"] {
        assert_eq!(
            poll_ready(cache.get_guarded(key, 1_000)).expect("cold get"),
            CacheRead::Miss,
            "cold key {key} must miss"
        );
    }
    assert_eq!(calls.load(Ordering::SeqCst), 3, "three L2 failures");

    poll_ready(cache.set_with_jitter("hot", b"v", 10_000, &mut entropy)).expect("seed hot");
    assert_eq!(
        poll_ready(cache.get_guarded("hot", 1_000)).expect("hot get"),
        CacheRead::Hit(b"v".to_vec()),
        "L1 must serve while L2 breaker is open"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 3, "L1 hit must not consult L2");

    assert_eq!(
        poll_ready(cache.get_guarded("cold-d", 1_000)).expect("fail fast"),
        CacheRead::Miss,
        "cold key must miss without consulting open breaker"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 3, "breaker must fail fast");

    assert_eq!(
        poll_ready(cache.get_guarded("cold-e", 16_000)).expect("half open"),
        CacheRead::Miss,
        "half-open probe still misses"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 4, "cooldown allows one probe");
}

#[test]
fn failed_l2_delete_is_queued_retried_and_flushed() {
    let clock: Arc<dyn Clock + Send + Sync> = Arc::new(SyncClock(1_000));
    let l1 = InMemoryCacheStore::with_clock(Arc::clone(&clock), 128);
    let l2 = FakeL2::new(clock);
    l2.fail_remove.store(true, Ordering::SeqCst);
    let remove_calls = Arc::clone(&l2.remove_calls);
    let fail_remove = Arc::clone(&l2.fail_remove);
    let mut cache = TieredCache::with_l2(l1, l2, 2);
    let mut entropy = Xoshiro256StarStar::from_env_or_default(0xCA00_0003);

    poll_ready(cache.set_with_jitter("t1|a", b"v", 10_000, &mut entropy)).expect("seed");
    assert_eq!(
        poll_ready(cache.invalidate_prefix("t1|", None)).expect("invalidate"),
        1,
        "L1 prefix invalidation count"
    );
    assert!(
        format!("{cache:?}").contains("pending_dels: 1"),
        "failed L2 delete must be queued"
    );

    assert_eq!(
        poll_ready(cache.flush_pending_deletes()),
        0,
        "failed flush must not report success"
    );
    assert!(
        format!("{cache:?}").contains("pending_dels: 1"),
        "failed flush must requeue"
    );

    fail_remove.store(false, Ordering::SeqCst);
    assert_eq!(
        poll_ready(cache.flush_pending_deletes()),
        1,
        "recovered flush must drain queue"
    );
    assert_eq!(
        poll_ready(cache.flush_pending_deletes()),
        0,
        "queue must be empty afterwards"
    );
    assert!(remove_calls.load(Ordering::SeqCst) >= 3, "delete was retried");
}

#[test]
fn schema_drift_and_short_envelopes_are_evicted() {
    fn stale(schema: u32) -> Vec<u8> {
        let mut raw = vec![1_u8];
        raw.extend_from_slice(&schema.to_le_bytes());
        raw.extend_from_slice(b"stale");
        raw
    }

    let clock: Arc<dyn Clock + Send + Sync> = Arc::new(SyncClock(1_000));
    let l1 = InMemoryCacheStore::with_clock(Arc::clone(&clock), 16);
    let l2 = InMemoryCacheStore::with_clock(Arc::clone(&clock), 16);
    let l1_probe = l1.clone();
    let l2_probe = l2.clone();
    l1.set_sync("drift", &stale(99), 60_000).expect("seed drift");
    l1.set_sync("short", b"x", 60_000).expect("seed short");
    l2.set_sync("drift-l2", &stale(99), 60_000).expect("seed l2");
    let mut cache = TieredCache::with_l2(l1, l2, 2);

    for key in ["drift", "short", "drift-l2"] {
        assert_eq!(
            poll_ready(cache.get_guarded(key, 1_000)).expect("guarded"),
            CacheRead::Miss,
            "stale envelope {key} must miss"
        );
    }
    assert_eq!(l1_probe.get_sync("drift").expect("l1 probe"), None, "L1 evicted");
    assert_eq!(l1_probe.get_sync("short").expect("l1 probe"), None, "short evicted");
    assert_eq!(l2_probe.get_sync("drift-l2").expect("l2 probe"), None, "L2 evicted");
}

#[test]
fn invalidation_is_published_for_remote_replicas() {
    let mut cache = TieredCache::l1_only(InMemoryCacheStore::new());
    let mut entropy = Xoshiro256StarStar::from_env_or_default(0xCA00_0004);
    poll_ready(cache.set_with_jitter("t1|a", b"v", 10_000, &mut entropy)).expect("seed");
    let bus = RecordingPubSub::default();
    assert_eq!(
        poll_ready(cache.invalidate_prefix("t1|", Some(&bus))).expect("publish"),
        1,
        "local invalidation count"
    );
    let log = bus.calls.lock().expect("pubsub log");
    assert_eq!(
        log.as_slice(),
        &[("cache.invalidate".to_owned(), b"t1|".to_vec())],
        "topic and payload must carry the invalidated prefix"
    );
}

#[test]
fn cache_control_parser_honors_quotes_and_delta_seconds() {
    let parsed = parse_cache_control("public, max-age=60, s-maxage=\"30\", ext=\"a,b\"");
    assert_eq!(parsed.max_age_secs, Some(60));
    assert_eq!(parsed.s_maxage_secs, Some(30));
    assert!(!parsed.no_store && !parsed.no_cache && !parsed.private);
    let hostile = parse_cache_control("ext=\"no-store, private\", No-Cache");
    assert!(hostile.no_cache, "directive after a quoted comma still parses");
    assert!(!hostile.no_store, "quoted directive text stays quoted");
    assert!(!hostile.private);
    assert_eq!(parse_cache_control("max-age=soon").max_age_secs, None, "invalid delta ignored");
    assert_eq!(parse_cache_control("MAX-AGE=0").max_age_secs, Some(0), "names are case-insensitive");
}

#[test]
fn cache_directive_decisions_cover_bypass_ttl_status_and_vary() {
    assert!(cache_read_bypassed("no-cache"));
    assert!(cache_read_bypassed("no-store"));
    assert!(cache_read_bypassed("max-age=0"));
    assert!(!cache_read_bypassed("public, max-age=60"));
    assert_eq!(effective_cache_ttl_ms(60_000, "public, max-age=1"), Some(1_000));
    assert_eq!(effective_cache_ttl_ms(60_000, "public, max-age=60, s-maxage=2"), Some(2_000), "s-maxage wins for shared caches");
    assert_eq!(effective_cache_ttl_ms(5_000, "public, max-age=60"), Some(5_000), "configured TTL caps freshness");
    assert_eq!(effective_cache_ttl_ms(60_000, "no-cache"), None);
    assert_eq!(effective_cache_ttl_ms(60_000, "private, max-age=60"), None);
    assert!(is_cacheable_status(200) && is_cacheable_status(204) && is_cacheable_status(301) && is_cacheable_status(304));
    assert!(!is_cacheable_status(302) && !is_cacheable_status(404) && !is_cacheable_status(503) && !is_cacheable_status(100));
    let base = HttpCacheMetadata { has_authorization: false, has_set_cookie: false, cache_control: "public", status: 200 };
    assert!(!is_http_response_cacheable(HttpCacheMetadata { cache_control: "public, max-age=0", ..base }), "max-age=0 never stored");
    assert!(!is_http_response_cacheable(HttpCacheMetadata { cache_control: "no-cache", ..base }), "no-cache never stored");
    assert!(!is_http_response_cacheable(HttpCacheMetadata { status: 302, ..base }), "status outside the whitelist never stored");
    assert!(vary_blocks_storage("Accept-Language"));
    assert!(vary_blocks_storage("*"));
    assert!(!vary_blocks_storage("Accept"));
    assert!(!vary_blocks_storage(""));
}
