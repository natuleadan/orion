//! Generation-aware invalidation for tiered cache clones.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use orion_contracts::test_util::Xoshiro256StarStar;
use orion_contracts::{BoxFuture, CacheStore, DomainError};
use orion_runtime::{InMemoryCacheStore, TieredCache};

fn poll_ready<F: core::future::Future>(fut: F) -> F::Output {
    let mut pinned = core::pin::pin!(fut);
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("expected ready future"),
    }
}

#[test]
fn clone_invalidation_discards_inflight_publication_and_followers_refuse_stale() {
    let store = InMemoryCacheStore::new();
    let probe = store.clone();
    let base = TieredCache::l1_only(store);
    let mut leader = base.clone();
    let mut follower = base.clone();
    let mut invalidator = base;

    {
        let mut leader_entropy = Xoshiro256StarStar::from_env_or_default(0xCA00_0041);
        let mut follower_entropy = Xoshiro256StarStar::from_env_or_default(0xCA00_0042);
        let released = Arc::new(AtomicBool::new(false));
        let leader_ran = Arc::new(AtomicBool::new(false));
        let follower_ran = Arc::new(AtomicBool::new(false));
        let leader_flag = Arc::clone(&leader_ran);
        let follower_flag = Arc::clone(&follower_ran);
        let release = Arc::clone(&released);

        let leader_fut = leader.get_or_load(
            "item",
            60_000,
            1_000,
            &mut leader_entropy,
            move || -> BoxFuture<'_, Result<Vec<u8>, orion_contracts::DomainError>> {
                leader_flag.store(true, Ordering::SeqCst);
                let release = Arc::clone(&release);
                Box::pin(async move {
                    std::future::poll_fn(move |_| {
                        if release.load(Ordering::SeqCst) {
                            Poll::Ready(())
                        } else {
                            Poll::Pending
                        }
                    })
                    .await;
                    Ok(b"stale".to_vec())
                })
            },
        );
        let follower_fut = follower.get_or_load(
            "item",
            60_000,
            1_000,
            &mut follower_entropy,
            move || -> BoxFuture<'_, Result<Vec<u8>, orion_contracts::DomainError>> {
                follower_flag.store(true, Ordering::SeqCst);
                Box::pin(async { Ok(b"follower".to_vec()) })
            },
        );
        let mut leader_fut = core::pin::pin!(leader_fut);
        let mut follower_fut = core::pin::pin!(follower_fut);
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        assert!(leader_fut.as_mut().poll(&mut cx).is_pending());
        assert!(leader_ran.load(Ordering::SeqCst), "leader loader started");
        assert!(follower_fut.as_mut().poll(&mut cx).is_pending());
        assert!(
            !follower_ran.load(Ordering::SeqCst),
            "follower joins the leader flight instead of running its loader"
        );

        assert_eq!(
            poll_ready(invalidator.invalidate_prefix("item", None)).expect("invalidate"),
            0,
            "nothing published yet"
        );

        released.store(true, Ordering::SeqCst);
        let leader_result = match leader_fut.as_mut().poll(&mut cx) {
            Poll::Ready(out) => out,
            Poll::Pending => panic!("leader must finish after release"),
        };
        assert_eq!(leader_result.expect("leader returns its own value"), b"stale");
        assert_eq!(probe.get_sync("item").expect("probe"), None, "stale write discarded");
        match follower_fut.as_mut().poll(&mut cx) {
            Poll::Ready(Err(err)) => assert_eq!(err.code(), "CACHE_LOAD_INVALIDATED"),
            Poll::Ready(Ok(value)) => panic!("follower must not receive stale value: {value:?}"),
            Poll::Pending => panic!("follower flight must not hang"),
        }
        assert!(!follower_ran.load(Ordering::SeqCst), "followers never run loaders");
    }

    let mut fresh_entropy = Xoshiro256StarStar::from_env_or_default(0xCA00_0043);
    let refilled = poll_ready(leader.get_or_load(
        "item",
        60_000,
        1_000,
        &mut fresh_entropy,
        || -> BoxFuture<'_, Result<Vec<u8>, orion_contracts::DomainError>> {
            Box::pin(async { Ok(b"fresh".to_vec()) })
        },
    ))
    .expect("next read recomputes");
    assert_eq!(refilled, b"fresh");
    assert!(
        probe.get_sync("item").expect("probe").is_some(),
        "fresh value is published after invalidation"
    );
}

#[derive(Clone)]
struct GatedL2 {
    inner: InMemoryCacheStore,
    gate: Arc<AtomicBool>,
    armed: Arc<AtomicBool>,
}

impl CacheStore for GatedL2 {
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, DomainError>> {
        let raw = self.inner.get_sync(key);
        let gate = Arc::clone(&self.gate);
        let armed = Arc::clone(&self.armed);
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
            raw
        })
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
        let out = self.inner.remove_by_prefix_sync(prefix);
        Box::pin(async move { out })
    }
}

#[test]
fn l2_read_invalidated_before_decode_is_not_promoted_or_served() {
    let l1 = InMemoryCacheStore::new();
    let l1_probe = l1.clone();
    let l2_inner = InMemoryCacheStore::new();
    l2_inner
        .set_sync("item", &[1_u8, 2, 0, 0, 0, b's', b't', b'a', b'l', b'e'], 60_000)
        .expect("seed l2");
    let l2 = GatedL2 {
        inner: l2_inner,
        gate: Arc::new(AtomicBool::new(false)),
        armed: Arc::new(AtomicBool::new(false)),
    };
    let mut cache = TieredCache::with_l2(l1, l2.clone(), 2);
    let mut invalidator = cache.clone();
    let fut = cache.get_guarded("item", 1_000);
    let mut fut = core::pin::pin!(fut);
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    assert!(fut.as_mut().poll(&mut cx).is_pending());
    assert!(l2.armed.load(Ordering::SeqCst), "L2 read captured raw value and waits");
    assert_eq!(
        poll_ready(invalidator.invalidate_prefix("item", None)).expect("invalidate"),
        0,
        "L2 invalidation after read captured"
    );
    l2.gate.store(true, Ordering::SeqCst);
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(Ok(orion_runtime::CacheRead::Miss)) => {}
        Poll::Ready(other) => panic!("stale L2 read must not be served or promoted: {other:?}"),
        Poll::Pending => panic!("guarded read must complete after release"),
    }
    assert_eq!(
        l1_probe.get_sync("item").expect("l1 probe"),
        None,
        "stale L2 value must not be promoted into L1"
    );
}

#[derive(Clone)]
struct GatedL1 {
    inner: InMemoryCacheStore,
    gate: Arc<AtomicBool>,
    armed: Arc<AtomicBool>,
}

impl CacheStore for GatedL1 {
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, DomainError>> {
        let out = self.inner.get_sync(key);
        Box::pin(async move { out })
    }

    fn set<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
        ttl_ms: u64,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        let inner = self.inner.clone();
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
            inner.set_sync(&key, &value, ttl_ms)
        })
    }

    fn remove_by_prefix<'a>(&'a self, prefix: &'a str) -> BoxFuture<'a, Result<u64, DomainError>> {
        let out = self.inner.remove_by_prefix_sync(prefix);
        Box::pin(async move { out })
    }
}

#[test]
fn l1_promotion_invalidated_during_set_is_evicted_and_misses() {
    let l1 = GatedL1 {
        inner: InMemoryCacheStore::new(),
        gate: Arc::new(AtomicBool::new(false)),
        armed: Arc::new(AtomicBool::new(false)),
    };
    let l1_probe = l1.inner.clone();
    let l2 = InMemoryCacheStore::new();
    l2.set_sync("item", &[1_u8, 2, 0, 0, 0, b's', b't', b'a', b'l', b'e'], 60_000)
        .expect("seed l2");
    let mut cache = TieredCache::with_l2(l1.clone(), l2, 2);
    let mut invalidator = cache.clone();
    let fut = cache.get_guarded("item", 1_000);
    let mut fut = core::pin::pin!(fut);
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    assert!(fut.as_mut().poll(&mut cx).is_pending());
    assert!(l1.armed.load(Ordering::SeqCst), "L1 promotion set in flight");
    assert_eq!(
        poll_ready(invalidator.invalidate_prefix("item", None)).expect("invalidate"),
        0
    );
    l1.gate.store(true, Ordering::SeqCst);
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(Ok(orion_runtime::CacheRead::Miss)) => {}
        Poll::Ready(other) => panic!("raced L1 promotion must miss: {other:?}"),
        Poll::Pending => panic!("guarded read must complete after release"),
    }
    assert_eq!(
        l1_probe.get_sync("item").expect("l1 probe"),
        None,
        "raced promotion after invalidation must be evicted from L1"
    );
}
