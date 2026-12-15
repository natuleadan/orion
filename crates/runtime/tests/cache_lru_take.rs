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
