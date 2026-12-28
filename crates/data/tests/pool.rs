//! Integration tests for the generic session pool and its registry.

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use orion_contracts::{ErrorKind, PoolHealthState};
use orion_data::pool::{
    DEGRADED_UTILIZATION_PCT, PoolPermit, PoolRegistry, SessionFactory, SessionPool, SpinWait,
};

mod common;

use common::SpinFactory;

struct CountingFactory {
    created: Arc<AtomicU32>,
}

impl SessionFactory<u32> for CountingFactory {
    fn create(&mut self) -> u32 {
        self.created.fetch_add(1, Ordering::SeqCst).wrapping_add(1)
    }
}

fn counting_pool(max: usize) -> (SessionPool<u32, CountingFactory, SpinFactory>, Arc<AtomicU32>) {
    let created = Arc::new(AtomicU32::new(0));
    let pool = SessionPool::new(max, CountingFactory { created: Arc::clone(&created) });
    (pool, created)
}

#[test]
fn acquires_up_to_max_then_denies_without_creating_more() {
    let (pool, created) = counting_pool(2);
    let first = pool.try_acquire().expect("pool lock").expect("first session");
    let second = pool.try_acquire().expect("pool lock").expect("second session");
    assert_eq!(*first, 1);
    assert_eq!(*second, 2);
    assert_eq!(pool.in_use_count().expect("counts"), 2);
    assert_eq!(pool.idle_count().expect("counts"), 0);
    assert!(pool.try_acquire().expect("pool lock").is_none(), "saturated pool denies");
    assert_eq!(created.load(Ordering::SeqCst), 2, "factory runs only up to the cap");
    drop(first);
    assert_eq!(pool.idle_count().expect("counts"), 1);
    assert_eq!(pool.in_use_count().expect("counts"), 1);
    drop(second);
}

#[test]
fn dropped_permits_are_reused_before_creating_new_sessions() {
    let (pool, created) = counting_pool(2);
    let first = pool.try_acquire().expect("pool lock").expect("first session");
    assert_eq!(*first, 1);
    drop(first);
    let reused = pool.try_acquire().expect("pool lock").expect("reused session");
    assert_eq!(*reused, 1, "returned session is handed out again");
    assert_eq!(created.load(Ordering::SeqCst), 1, "no extra session was created");
}

#[test]
fn closure_factory_satisfies_the_session_factory_port() {
    let pool: SessionPool<u32, _, SpinFactory> = SessionPool::new(1, || 7_u32);
    let permit = pool.try_acquire().expect("pool lock").expect("session");
    assert_eq!(*permit, 7);
}

#[test]
fn health_reports_healthy_degraded_and_saturated() {
    let (pool, _) = counting_pool(100);
    assert_eq!(pool.health_snapshot().expect("health").state, PoolHealthState::Healthy);
    let mut permits = Vec::new();
    for _ in 0..DEGRADED_UTILIZATION_PCT {
        permits.push(pool.try_acquire().expect("pool lock").expect("session"));
    }
    let degraded = pool.health_snapshot().expect("health");
    assert_eq!(degraded.state, PoolHealthState::Degraded);
    assert_eq!(degraded.utilization_pct, DEGRADED_UTILIZATION_PCT);
    for _ in DEGRADED_UTILIZATION_PCT..100 {
        permits.push(pool.try_acquire().expect("pool lock").expect("session"));
    }
    let saturated = pool.health_snapshot().expect("health");
    assert_eq!(saturated.state, PoolHealthState::Saturated);
    assert_eq!(saturated.utilization_pct, 100);
    drop(permits);
    assert_eq!(pool.health_snapshot().expect("health").state, PoolHealthState::Healthy);
}

#[test]
fn zero_max_denies_every_acquisition() {
    let (pool, created) = counting_pool(0);
    assert!(pool.try_acquire().expect("pool lock").is_none());
    assert_eq!(created.load(Ordering::SeqCst), 0);
    let health = pool.health_snapshot().expect("health");
    assert_eq!(health.state, PoolHealthState::Saturated);
    assert_eq!(health.utilization_pct, 100, "zero-cap pool reports full utilization");
}

#[test]
fn registry_registers_replaces_and_resolves_by_name() {
    let registry = PoolRegistry::<u32, CountingFactory, SpinFactory>::new();
    assert!(registry.is_empty().expect("registry lock"));
    assert!(registry.get("primary").expect("registry lock").is_none());
    let empty_name = registry.register("", counting_pool(1).0).expect_err("empty name rejected");
    assert_eq!(empty_name.kind(), ErrorKind::InvalidInput);
    let (pool, _) = counting_pool(1);
    assert!(registry.register("primary", pool.clone()).expect("register").is_none());
    assert!(!registry.is_empty().expect("registry lock"));
    assert_eq!(registry.get("primary").expect("registry lock").expect("registered").max_sessions(), 1);
    let via_registry = registry.get("primary").expect("registry lock").expect("registered");
    let acquired = via_registry.try_acquire().expect("pool lock").expect("session via registry clone");
    assert_eq!(*acquired, 1);
    assert_eq!(
        pool.in_use_count().expect("counts"),
        1,
        "clones share one pool: acquisition is visible from the original handle"
    );
    drop(acquired);
    let (replacement, _) = counting_pool(4);
    let previous = registry.register("primary", replacement).expect("register");
    assert_eq!(previous.expect("replaced pool").max_sessions(), 1);
    assert_eq!(
        registry.get("primary").expect("registry lock").expect("registered").max_sessions(),
        4
    );
}

#[test]
fn public_handles_are_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<SessionPool<u32, CountingFactory, SpinFactory>>();
    assert_send_sync::<PoolPermit<u32, CountingFactory, SpinFactory>>();
    assert_send_sync::<PoolRegistry<u32, CountingFactory, SpinFactory>>();
}

#[test]
fn bounded_acquire_fails_typed_when_exhausted_and_succeeds_after_release() {
    let (pool, _created) = counting_pool(1);
    let held = pool.try_acquire().expect("pool lock").expect("only session");
    let err = pool.try_acquire_bounded(4).expect_err("exhausted pool must fail typed");
    assert_eq!(err.kind(), ErrorKind::Timeout);
    assert_eq!(err.code(), "POOL_ACQUIRE_TIMEOUT");
    let err_zero = pool.try_acquire_bounded(0).expect_err("zero attempts still bounded");
    assert_eq!(err_zero.code(), "POOL_ACQUIRE_TIMEOUT");

    drop(held);
    let acquired = pool
        .try_acquire_bounded(2)
        .expect("pool lock after release")
        .expect("session available after release");
    assert_eq!(*acquired, 1, "released session is reused");
}

#[test]
fn pool_implements_health_probe_with_saturation_state() {
    use orion_contracts::{HealthProbe, PoolHealthState};

    let (pool, _created) = counting_pool(2);
    let as_indicator: &dyn HealthProbe = &pool;
    let healthy = futures_block_on(as_indicator.health()).expect("health readable");
    assert_eq!(healthy.state, PoolHealthState::Healthy);
    assert_eq!(healthy.utilization_pct, 0);

    let _first = pool.try_acquire().expect("pool lock").expect("first");
    let _second = pool.try_acquire().expect("pool lock").expect("second");
    let saturated = futures_block_on(as_indicator.health()).expect("health readable");
    assert_eq!(saturated.state, PoolHealthState::Saturated);
    assert_eq!(saturated.utilization_pct, 100);
}

fn futures_block_on<F: std::future::Future>(future: F) -> F::Output {
    use std::task::{Context, Poll, Waker};
    let mut future = core::pin::pin!(future);
    let waker = Waker::noop();
    let mut context = Context::from_waker(waker);
    match future.as_mut().poll(&mut context) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("health future must be immediately ready"),
    }
}


#[test]
fn concurrent_acquires_never_deliver_one_session_twice_and_release_on_panic() {
    use std::collections::BTreeSet;
    use std::sync::atomic::AtomicUsize;
    use std::sync::{Arc, Barrier, Mutex};

    let next = Arc::new(AtomicUsize::new(0));
    let factory_next = Arc::clone(&next);
    let pool: SessionPool<usize, _, SpinFactory> =
        SessionPool::new(2, move || factory_next.fetch_add(1, Ordering::SeqCst) + 1);
    let active: Arc<Mutex<BTreeSet<usize>>> = Arc::new(Mutex::new(BTreeSet::new()));
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let pool = pool.clone();
        let active = Arc::clone(&active);
        let barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            for _ in 0..32 {
                if let Ok(Some(permit)) = pool.try_acquire() {
                    let id = *permit;
                    assert!(
                        active.lock().expect("active lock").insert(id),
                        "same session delivered twice concurrently"
                    );
                    std::thread::yield_now();
                    active.lock().expect("active lock").remove(&id);
                }
            }
        }));
    }
    for handle in handles {
        handle.join().expect("thread");
    }
    assert!(pool.idle_count().expect("idle") <= 2);

    let (pool2, _) = counting_pool(1);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _held = pool2.try_acquire().expect("pool lock").expect("session");
        panic!("unwind while holding permit");
    }));
    assert!(result.is_err());
    let reacquired = pool2
        .try_acquire_with_deadline(10, &StepClock::new(0, 0), &mut SpinWait)
        .expect("pool lock after unwind")
        .expect("permit returned during unwind");
    assert_eq!(*reacquired, 1);
}

struct StepClock {
    now: std::sync::atomic::AtomicUsize,
    increment: usize,
}

impl StepClock {
    fn new(start: usize, increment: usize) -> Self {
        Self { now: std::sync::atomic::AtomicUsize::new(start), increment }
    }
}

impl orion_contracts::MonotonicClockPort for StepClock {
    fn now_ms(&self) -> u64 {
        let previous = self.now.fetch_add(self.increment, Ordering::SeqCst);
        u64::try_from(previous).unwrap_or(u64::MAX)
    }
}

struct StepWait;

impl orion_data::pool::PoolWait for StepWait {
    fn wait(&mut self) {
        std::thread::yield_now();
    }
}

#[test]
fn deadline_acquire_uses_injected_clock_and_typed_timeout() {
    let (pool, _) = counting_pool(1);
    let held = pool.try_acquire().expect("pool lock").expect("only session");
    let clock = StepClock::new(0, 5);
    let mut wait = StepWait;
    let err = pool
        .try_acquire_with_deadline(10, &clock, &mut wait)
        .expect_err("deadline expires");
    assert_eq!(err.kind(), ErrorKind::Timeout);
    assert_eq!(err.code(), "POOL_ACQUIRE_TIMEOUT");

    drop(held);
    let permit = pool
        .try_acquire_with_deadline(100, &clock, &mut SpinWait)
        .expect("pool lock")
        .expect("released session");
    assert_eq!(*permit, 1);
}

#[test]
fn discard_drops_broken_session_without_returning_to_idle() {
    let (pool, created) = counting_pool(1);
    let first = pool.try_acquire().expect("pool lock").expect("first session");
    assert_eq!(*first, 1);
    assert_eq!(pool.in_use_count().expect("in_use"), 1);

    first.discard();
    assert_eq!(pool.idle_count().expect("idle"), 0);
    assert_eq!(pool.in_use_count().expect("in_use"), 0);

    let second = pool.try_acquire().expect("pool lock").expect("replacement session");
    assert_eq!(*second, 2, "discarded session must not be reused");
    assert_eq!(created.load(Ordering::SeqCst), 2);
}
