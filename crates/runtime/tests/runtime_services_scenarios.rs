//! Scenario, adversarial, and 1,000-case property tests for `orion-runtime`.

use std::collections::BTreeMap;
use std::sync::Arc;

use orion_contracts::test_util::{SyntheticClock, Xoshiro256StarStar};
use orion_contracts::{
    BoxFuture, Clock, DistributedLockPort, DomainError, EntropySource, ErrorKind, JobQueuePort,
    OperationCall, OperationOutput, OutboundHttpPort, Timestamp,
};
use orion_runtime::jobs::SharedJobQueue;
use orion_runtime::{
    BloomFilter, CacheRead, TopicBus, HttpCacheKey, HttpCacheMetadata, InMemoryCacheStore, JobLane,
    JobQueue, JobStatus, OverlapPolicy, RuntimeError, Scheduler, SlowConsumerPolicy, TieredCache,
    apply_ttl_jitter, cron_matches_utc, is_http_response_cacheable,
};
use orion_security::SsrfPolicy;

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

struct TestEntropy(Xoshiro256StarStar);
impl EntropySource for TestEntropy {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(8) {
            let v = self.0.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
}

struct OkLock;
impl DistributedLockPort for OkLock {
    fn try_acquire<'a>(&'a self, _n: &'a str, _ttl: u64) -> BoxFuture<'a, Result<Option<u64>, DomainError>> {
        Box::pin(async { Ok(Some(7)) })
    }
    fn release<'a>(&'a self, _n: &'a str, _tok: u64) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async { Ok(()) })
    }
}

struct MockWebhookHttp;
impl OutboundHttpPort for MockWebhookHttp {
    fn send<'a>(
        &'a self,
        _ctx: &'a orion_contracts::CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            assert!(
                call.metadata
                    .get("x-orion-signature")
                    .is_some_and(|v| v.starts_with("sha256=")),
                "hmac signature header must be present"
            );
            Ok(OperationOutput {
                status: 200,
                payload: b"ok".to_vec(),
                metadata: BTreeMap::new(),
            })
        })
    }
}

#[test]
fn job_queue_ssrf_reaper_ttl_delete_and_hmac_callback() {
    let mut jq = JobQueue::new(SsrfPolicy::default(), 1, 1);
 // Rejects IPv6 loopback and RFC 1918 callbacks via real SsrfPolicy.
    assert!(jq.enqueue("bad1", JobLane::Standard, Some(String::from("https://[::1]/cb")), 10).is_err());
    assert!(jq.enqueue("bad2", JobLane::Standard, Some(String::from("https://10.0.0.5/cb")), 10).is_err());

    jq.enqueue("j1", JobLane::Vip, Some(String::from("https://hooks.example.test/cb")), 100)
        .expect("enqueue");
 // Deduplicate pending job.
    jq.enqueue("j1", JobLane::Vip, None, 101).expect("dedup");
    assert_eq!(jq.pop_next(200).expect("lease").id, "j1");
    assert_eq!(jq.delete("j1").unwrap_err().kind(), ErrorKind::Conflict);
    assert_eq!(jq.reap_stuck(1_500, 1_000, 3), 1);
    assert_eq!(jq.get("j1").expect("requeued").status, JobStatus::Pending);

    let out = poll_ready(jq.dispatch_callback("j1", b"secret", b"{\"ok\":true}", &MockWebhookHttp, 1_600, 2))
        .expect("hmac callback");
    assert_eq!(out, b"ok");
    let shared = SharedJobQueue::default();
    poll_ready(shared.enqueue("vip", b"{}")).expect("port enqueue");

    jq.fail_validation("j1", "invalid payload", 2_000);
    assert_eq!(jq.evict_expired(10_000, 5_000), 1);
    assert_eq!(jq.delete("missing").unwrap_err().kind(), ErrorKind::NotFound);
    assert_ne!(jq.drain_events().len(), 0);
}

#[test]
fn event_bus_policies_panic_isolation_and_scheduler() {
    let mut bus = TopicBus::new(16);
    bus.subscribe("s_oldest", "orders", 1, SlowConsumerPolicy::DropOldest);
    bus.subscribe("s_newest", "orders", 1, SlowConsumerPolicy::DropNewest);
    bus.subscribe_handler("panicker", "orders", |_| panic!("boom"));
    bus.publish("orders", b"first").expect("pub 1");
    bus.publish("orders", b"second").expect("pub 2");
    assert_eq!(bus.poll_subscriber("s_oldest")[0].payload, b"second");
    assert_eq!(bus.poll_subscriber("s_newest")[0].payload, b"first");
    assert_eq!(bus.dlq().len(), 2);
    assert_eq!(bus.shutdown_drain(), 0);

    assert!(cron_matches_utc("0,30 9-17 * * 1-5", 30, 12, 10, 6, 3));
    assert!(!cron_matches_utc("0,30 9-17 * * 1-5", 15, 12, 10, 6, 3));

    let mut sched = Scheduler::new();
    let clock = SyntheticClock::new(120_000);
    assert!(
        poll_ready(sched.tick_with_clock("sync", &clock, OverlapPolicy::SkipIfRunning, &OkLock))
            .expect("tick 1")
    );
 // SkipIfRunning blocks overlap until mark_finished.
    assert!(
        !poll_ready(sched.tick_with_clock("sync", &clock, OverlapPolicy::SkipIfRunning, &OkLock))
            .expect("overlap skipped")
    );
    sched.mark_finished("sync");
    sched.pause();
    sched.shutdown();
    assert_eq!(sched.resume(), Err(RuntimeError::ShutdownTriggered));
}

#[test]
fn tiered_cache_defenses_and_properties() {
    let clock: Arc<dyn Clock + Send + Sync> = Arc::new(SyncClock(1_000));
    let l1 = InMemoryCacheStore::with_clock(Arc::clone(&clock), 128);
    let l2 = InMemoryCacheStore::with_clock(clock, 128);
    let mut cache = TieredCache::with_l2(l1, l2, 2).with_bloom(BloomFilter::new(16));
    let mut entropy = TestEntropy(Xoshiro256StarStar::from_env_or_default(0xCA00_0001));

    let key = HttpCacheKey::composite("t1", "json", "public", "page=1");
    assert!(!is_http_response_cacheable(HttpCacheMetadata {
        has_authorization: true,
        has_set_cookie: false,
        cache_control: "public, max-age=60",
        status: 200,
    }));
    assert!(is_http_response_cacheable(HttpCacheMetadata {
        has_authorization: false,
        has_set_cookie: false,
        cache_control: "public, max-age=60",
        status: 200,
    }));

    poll_ready(cache.set_with_jitter(&key, b"cached-body", 10_000, &mut entropy)).expect("set");
    assert_eq!(
        poll_ready(cache.get_guarded(&key, 1_000)).expect("get"),
        CacheRead::Hit(b"cached-body".to_vec())
    );
    poll_ready(cache.set_negative("missing-key")).expect("neg");
    assert_eq!(
        poll_ready(cache.get_guarded("missing-key", 1_000)).expect("neg hit"),
        CacheRead::NegativeHit
    );
    assert_eq!(
        poll_ready(cache.get_guarded("definitely-absent", 1_000)).expect("bloom"),
        CacheRead::Miss
    );
    assert_eq!(poll_ready(cache.invalidate_prefix("t1|", None)).expect("inv"), 1);

 //: 1,000-case deterministic ±5% TTL jitter property.
    for _ in 0..1_000 {
        let j = apply_ttl_jitter(10_000, &mut entropy);
        assert!((9_500..=10_500).contains(&j));
    }
}

#[cfg(feature = "parallel")]
#[test]
fn parallel_executor_bounds_concurrency_preserves_order_and_sequences_waves() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use orion_runtime::ParallelExecutor;

    let exec = ParallelExecutor::new(2);
    assert_eq!(exec.max_concurrency(), 2);
    assert_eq!(ParallelExecutor::new(0).max_concurrency(), 1);

    let active = AtomicUsize::new(0);
    let peak = AtomicUsize::new(0);
    let out = exec.map_bounded(vec![10, 20, 30, 40, 50], |x| {
        let now = active.fetch_add(1, Ordering::AcqRel) + 1;
        peak.fetch_max(now, Ordering::AcqRel);
        std::thread::sleep(Duration::from_millis(x.try_into().unwrap_or(5)));
        active.fetch_sub(1, Ordering::AcqRel);
        x * 2
    });
    assert_eq!(out, vec![20, 40, 60, 80, 100]);
    assert_eq!(peak.load(Ordering::Acquire), 2);

    let wave_log = std::sync::Mutex::new(Vec::new());
    let waves_out = exec.run_waves(vec![vec![1, 2], vec![3, 4]], |v| {
        if let Ok(mut guard) = wave_log.lock() {
            guard.push(v);
        }
        v + 10
    });
    assert_eq!(waves_out, vec![vec![11, 12], vec![13, 14]]);
    let logged = wave_log.lock().expect("wave log");
    assert!(logged[..2].iter().all(|v| *v <= 2));
    assert!(logged[2..].iter().all(|v| *v >= 3));
}

#[cfg(feature = "parallel")]
#[test]
#[should_panic(expected = "worker panic propagates")]
fn parallel_executor_propagates_worker_panics() {
    use orion_runtime::ParallelExecutor;

    let exec = ParallelExecutor::new(2);
    let _ = exec.map_bounded(vec![1, 2], |x| {
        assert!(x != 2, "worker panic propagates");
        x
    });
}
