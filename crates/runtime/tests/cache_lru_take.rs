#![cfg(feature = "cache")]
#![allow(missing_docs, reason = "integration test")]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use orion_contracts::test_util::Xoshiro256StarStar;
use orion_contracts::{Clock, EntropySource, Timestamp};
use orion_runtime::{InMemoryCacheStore, TieredCache};

struct StubEpochClock;

impl Clock for StubEpochClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_unix_millis(1_000)
    }
}

struct TestEntropy(Xoshiro256StarStar);

impl EntropySource for TestEntropy {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(8) {
            let v = self.0.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
}

fn wall_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
}

#[test]
fn lru_evicts_least_recently_used_and_updates_do_not_evict() {
    let store = InMemoryCacheStore::with_clock(Arc::new(StubEpochClock), 3);
    store.set_sync("a", b"1", 60_000).expect("set a");
    store.set_sync("b", b"2", 60_000).expect("set b");
    store.set_sync("c", b"3", 60_000).expect("set c");
    assert_eq!(store.get_sync("a").expect("get a"), Some(b"1".to_vec()), "touch a makes it most recent");
    store.set_sync("d", b"4", 60_000).expect("set d evicts lru");
    assert_eq!(store.get_sync("b").expect("get b"), None, "b was least recently used");
    assert_eq!(store.get_sync("a").expect("get a"), Some(b"1".to_vec()));
    assert_eq!(store.get_sync("c").expect("get c"), Some(b"3".to_vec()));
    assert_eq!(store.get_sync("d").expect("get d"), Some(b"4".to_vec()));

    store.set_sync("a", b"updated", 60_000).expect("update a in place");
    assert_eq!(store.get_sync("a").expect("get a"), Some(b"updated".to_vec()));
    assert_eq!(store.get_sync("c").expect("get c"), Some(b"3".to_vec()), "update must not evict neighbors");
    assert_eq!(store.get_sync("d").expect("get d"), Some(b"4".to_vec()));
}

#[tokio::test]
async fn get_or_load_loads_once_then_serves_cache_and_negative_blocks() {
    let mut cache = TieredCache::l1_only(InMemoryCacheStore::new());
    let mut entropy = TestEntropy(Xoshiro256StarStar::from_seed(42));
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_clone = Arc::clone(&calls);
    let loaded = cache
        .get_or_load("key-1", 60_000, wall_now_ms(), &mut entropy, move || {
            let calls = Arc::clone(&calls_clone);
            Box::pin(async move {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(b"loaded".to_vec())
            })
        })
        .await
        .expect("first load");
    assert_eq!(loaded, b"loaded");
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let calls_clone = Arc::clone(&calls);
    let cached = cache
        .get_or_load("key-1", 60_000, wall_now_ms(), &mut entropy, move || {
            let calls = Arc::clone(&calls_clone);
            Box::pin(async move {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(b"reloaded".to_vec())
            })
        })
        .await
        .expect("cached load");
    assert_eq!(cached, b"loaded", "second read serves the stored payload");
    assert_eq!(calls.load(Ordering::SeqCst), 1, "loader runs once");

    cache.set_negative("absent").await.expect("negative sentinel");
    let blocked = cache
        .get_or_load("absent", 60_000, wall_now_ms(), &mut entropy, || {
            Box::pin(async { Ok(b"should-not-load".to_vec()) })
        })
        .await
        .expect_err("negative sentinel blocks the loader");
    assert_eq!(blocked.code(), "CACHE_NEGATIVE");
}

struct Gate {
    released: std::sync::Mutex<bool>,
    wakers: std::sync::Mutex<Vec<std::task::Waker>>,
}

impl Gate {
    fn release(&self) {
        *self.released.lock().expect("gate lock") = true;
        for waker in self.wakers.lock().expect("waker lock").drain(..) {
            waker.wake();
        }
    }

    async fn wait(&self) {
        std::future::poll_fn(|cx| {
            let released = self.released.lock().expect("gate lock");
            if *released {
                std::task::Poll::Ready(())
            } else {
                self.wakers.lock().expect("waker lock").push(cx.waker().clone());
                std::task::Poll::Pending
            }
        })
        .await;
    }
}

fn new_gate() -> Arc<Gate> {
    Arc::new(Gate {
        released: std::sync::Mutex::new(false),
        wakers: std::sync::Mutex::new(Vec::new()),
    })
}

#[tokio::test]
async fn concurrent_misses_share_one_loader_across_caches_sharing_flights() {
    let mut leader_cache = TieredCache::l1_only(InMemoryCacheStore::new());
    let flights = leader_cache.load_flights();
    let mut follower_cache =
        TieredCache::l1_only(InMemoryCacheStore::new()).with_load_flights(Arc::clone(&flights));

    let leader_calls = Arc::new(AtomicUsize::new(0));
    let follower_calls = Arc::new(AtomicUsize::new(0));
    let gate = new_gate();

    let leader_run = Arc::clone(&leader_calls);
    let gate_run = Arc::clone(&gate);
    let leader = async {
        let mut entropy = TestEntropy(Xoshiro256StarStar::from_seed(7));
        leader_cache
            .get_or_load("shared-key", 60_000, wall_now_ms(), &mut entropy, move || {
                let calls = Arc::clone(&leader_run);
                let gate = Arc::clone(&gate_run);
                Box::pin(async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    gate.wait().await;
                    Ok(b"shared".to_vec())
                })
            })
            .await
    };
    let follower_run = Arc::clone(&follower_calls);
    let follower = async {
        let mut entropy = TestEntropy(Xoshiro256StarStar::from_seed(9));
        follower_cache
            .get_or_load("shared-key", 60_000, wall_now_ms(), &mut entropy, move || {
                let calls = Arc::clone(&follower_run);
                Box::pin(async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(b"duplicate".to_vec())
                })
            })
            .await
    };
    let releaser = async {
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        gate.release();
    };

    let (leader_out, follower_out, ()) = tokio::join!(leader, follower, releaser);
    assert_eq!(leader_out.expect("leader value"), b"shared");
    assert_eq!(follower_out.expect("follower value"), b"shared", "follower receives the leader payload");
    assert_eq!(leader_calls.load(Ordering::SeqCst), 1, "loader ran once");
    assert_eq!(follower_calls.load(Ordering::SeqCst), 0, "follower loader never ran");
}

#[tokio::test]
async fn leader_error_is_shared_with_followers_without_running_their_loader() {
    let mut leader_cache = TieredCache::l1_only(InMemoryCacheStore::new());
    let flights = leader_cache.load_flights();
    let mut follower_cache =
        TieredCache::l1_only(InMemoryCacheStore::new()).with_load_flights(Arc::clone(&flights));
    let leader_calls = Arc::new(AtomicUsize::new(0));
    let follower_calls = Arc::new(AtomicUsize::new(0));
    let gate = new_gate();

    let leader_run = Arc::clone(&leader_calls);
    let gate_run = Arc::clone(&gate);
    let leader = async {
        let mut entropy = TestEntropy(Xoshiro256StarStar::from_seed(11));
        leader_cache
            .get_or_load("err-key", 60_000, wall_now_ms(), &mut entropy, move || {
                let calls = Arc::clone(&leader_run);
                let gate = Arc::clone(&gate_run);
                Box::pin(async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    gate.wait().await;
                    Err(orion_contracts::DomainError::new(
                        orion_contracts::ErrorKind::Internal,
                        "BOOM",
                        "boom",
                    ))
                })
            })
            .await
    };
    let follower_run = Arc::clone(&follower_calls);
    let follower = async {
        let mut entropy = TestEntropy(Xoshiro256StarStar::from_seed(13));
        follower_cache
            .get_or_load("err-key", 60_000, wall_now_ms(), &mut entropy, move || {
                let calls = Arc::clone(&follower_run);
                Box::pin(async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(b"duplicate".to_vec())
                })
            })
            .await
    };
    let releaser = async {
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        gate.release();
    };

    let (leader_out, follower_out, ()) = tokio::join!(leader, follower, releaser);
    assert_eq!(leader_out.expect_err("leader errors").code(), "BOOM");
    assert_eq!(follower_out.expect_err("follower shares leader error").code(), "BOOM");
    assert_eq!(leader_calls.load(Ordering::SeqCst), 1);
    assert_eq!(follower_calls.load(Ordering::SeqCst), 0, "follower loader never ran");
}
