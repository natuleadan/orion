//! Typed single-flight call coalescing to prevent cache stampedes.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use core::fmt;
use std::sync::{Condvar, Mutex};

/// Outcome of [`SingleFlight::run_shared`], indicating whether this caller executed `f`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlightOutcome<V, E> {
    /// Shared result produced by the leader call.
    pub result: Result<V, E>,
    /// `true` if this caller executed `f`, `false` if it shared an in-flight leader result.
    pub executed: bool,
}

enum FlightState<V, E> {
    Running,
    Done(Result<V, E>),
    Panicked,
}

struct InFlight<V, E> {
    state: Mutex<FlightState<V, E>>,
    ready: Condvar,
}

impl<V, E> InFlight<V, E> {
    fn new() -> Self {
        Self {
            state: Mutex::new(FlightState::Running),
            ready: Condvar::new(),
        }
    }
}

fn lock_calls<K: Ord, V, E>(
    calls: &Mutex<std::collections::BTreeMap<K, Arc<InFlight<V, E>>>>,
) -> std::sync::MutexGuard<'_, std::collections::BTreeMap<K, Arc<InFlight<V, E>>>> {
    match calls.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn lock_slot<V, E>(slot: &InFlight<V, E>) -> std::sync::MutexGuard<'_, FlightState<V, E>> {
    match slot.state.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn forget_flight<K, V, E>(calls: &Mutex<std::collections::BTreeMap<K, Arc<InFlight<V, E>>>>, key: &K, slot: &Arc<InFlight<V, E>>)
where
    K: Ord + Clone,
{
    let mut calls = lock_calls(calls);
    if calls.get(key).is_some_and(|current| Arc::ptr_eq(current, slot)) {
        calls.remove(key);
    }
}

fn await_slot<V: Clone, E: Clone>(slot: &InFlight<V, E>) -> Result<V, E> {
    let mut state = lock_slot(slot);
    loop {
        match &*state {
            FlightState::Running => {
                state = match slot.ready.wait(state) {
                    Ok(guard) => guard,
                    Err(poisoned) => poisoned.into_inner(),
                };
            }
            FlightState::Done(result) => return result.clone(),
            FlightState::Panicked => {
                std::panic::resume_unwind(Box::new(String::from("single-flight leader panicked")));
            }
        }
    }
}

/// Shares one execution among callers waiting on the same key; a single leader runs the closure while followers receive its result.
pub struct SingleFlight<K: Ord, V, E> {
    calls: Mutex<BTreeMap<K, Arc<InFlight<V, E>>>>,
}

/// Multi-shard [`SingleFlight`] reducing lock contention across distinct keys.
pub struct ShardedSingleFlight<K: Ord + core::hash::Hash, V, E> {
    shards: [SingleFlight<K, V, E>; 16],
}

impl<K: Ord + core::hash::Hash, V, E> Default for ShardedSingleFlight<K, V, E> {
    fn default() -> Self {
        Self {
            shards: core::array::from_fn(|_| SingleFlight::default()),
        }
    }
}

impl<K: Ord + core::hash::Hash, V, E> fmt::Debug for ShardedSingleFlight<K, V, E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShardedSingleFlight")
            .field("shards", &self.shards.len())
            .finish()
    }
}

impl<K: Ord + core::hash::Hash + Clone, V: Clone + Send + Sync + 'static, E: Clone + Send + Sync + 'static>
    ShardedSingleFlight<K, V, E>
{
    /// Creates an empty 16-shard [`ShardedSingleFlight`] coordinator.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn shard_for(&self, key: &K) -> &SingleFlight<K, V, E> {
        use core::hash::Hasher as _;
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        key.hash(&mut hasher);
        let idx = usize::try_from(hasher.finish() & 15).unwrap_or(0);
        &self.shards[idx]
    }

    /// Runs `f` on the shard owning `key`, sharing one execution per key.
    ///
    /// # Errors
    ///
    /// Returns the leader's error `E` if `f` fails.
    pub fn do_call(&self, key: K, f: impl FnOnce() -> Result<V, E>) -> Result<V, E> {
        self.shard_for(&key).do_call(key, f)
    }

    /// Runs `f` on the shard owning `key` and reports whether this caller led.
    pub fn run_shared(&self, key: K, f: impl FnOnce() -> Result<V, E>) -> FlightOutcome<V, E> {
        self.shard_for(&key).run_shared(key, f)
    }
}

impl<K: Ord, V, E> Default for SingleFlight<K, V, E> {
    fn default() -> Self {
        Self {
            calls: Mutex::new(BTreeMap::new()),
        }
    }
}

impl<K: Ord, V, E> fmt::Debug for SingleFlight<K, V, E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let inflight = self.calls.lock().map_or(0, |g| g.len());
        f.debug_struct("SingleFlight")
            .field("inflight", &inflight)
            .finish()
    }
}

impl<K: Ord + Clone, V: Clone + Send + Sync + 'static, E: Clone + Send + Sync + 'static> SingleFlight<K, V, E> {
    /// Creates an empty [`SingleFlight`] coordinator.
    #[must_use]
    pub fn new() -> Self {
        Self {
            calls: Mutex::new(BTreeMap::new()),
        }
    }

    /// Runs `f` when no call for `key` is active; otherwise waits for the active call.
    ///
    /// # Panics
    ///
    /// Panics when the in-flight leader panics (see [`Self::run_shared`]).
    ///
    /// # Errors
    ///
    /// Returns the leader's error `E` if `f` fails.
    pub fn do_call(&self, key: K, f: impl FnOnce() -> Result<V, E>) -> Result<V, E> {
        self.run_shared(key, f).result
    }

    /// Runs `f` when no call for `key` is active; otherwise waits for the active call and reports whether this caller led.
    ///
    /// Publication linearizes before the registry entry is forgotten, so no
    /// second execution can start while followers of this generation are
    /// still being served.
    ///
    /// # Panics
    ///
    /// Panics if the leader panics: the leader resumes its original payload
    /// and followers panic with a stable message. The key is freed either way.
    #[expect(clippy::needless_pass_by_value, reason = "followers intentionally drop the unused leader closure")]
    pub fn run_shared(&self, key: K, f: impl FnOnce() -> Result<V, E>) -> FlightOutcome<V, E> {
        let (slot, is_leader) = {
            let mut calls = lock_calls(&self.calls);
            if let Some(existing) = calls.get(&key) {
                (Arc::clone(existing), false)
            } else {
                let created = Arc::new(InFlight::new());
                calls.insert(key.clone(), Arc::clone(&created));
                (created, true)
            }
        };
        if !is_leader {
            return FlightOutcome {
                result: await_slot(&slot),
                executed: false,
            };
        }
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let result = f();
            let stored = result.clone();
            (stored, result)
        }));
        let mut state = lock_slot(&slot);
        match outcome {
            Ok((stored, result)) => {
                *state = FlightState::Done(stored);
                slot.ready.notify_all();
                drop(state);
                forget_flight(&self.calls, &key, &slot);
                FlightOutcome { result, executed: true }
            }
            Err(payload) => {
                *state = FlightState::Panicked;
                slot.ready.notify_all();
                drop(state);
                forget_flight(&self.calls, &key, &slot);
                std::panic::resume_unwind(payload)
            }
        }
    }

}

#[cfg(test)]
mod tests {
    use alloc::sync::Arc;
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;
    use std::time::Duration;

    use super::SingleFlight;

    fn wait_until(mut condition: impl FnMut() -> bool, label: &str) {
        for _ in 0..2000 {
            if condition() {
                return;
            }
            thread::sleep(Duration::from_millis(1));
        }
        panic!("deadline exceeded waiting for {label}");
    }

    #[test]
    fn single_flight_coalesces_concurrent_callers_for_same_key() {
        use core::sync::atomic::AtomicBool;

        let sf = Arc::new(SingleFlight::<&'static str, usize, &'static str>::new());
        let executions = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(AtomicBool::new(false));

        let mut handles = Vec::new();
        for _ in 0..8 {
            let sf_c = Arc::clone(&sf);
            let exec_c = Arc::clone(&executions);
            let started_c = Arc::clone(&started);
            let release_c = Arc::clone(&release);
            handles.push(thread::spawn(move || {
                started_c.fetch_add(1, Ordering::SeqCst);
                sf_c.run_shared("user:42", || {
                    exec_c.fetch_add(1, Ordering::SeqCst);
                    for _ in 0..5000 {
                        if release_c.load(Ordering::SeqCst) {
                            break;
                        }
                        thread::sleep(Duration::from_millis(1));
                    }
                    Ok(42)
                })
            }));
        }

        wait_until(
            || started.load(Ordering::SeqCst) == 8 && executions.load(Ordering::SeqCst) >= 1,
            "all callers started and leader entered",
        );
        // Bounded settle while the leader stays blocked on the release flag,
        // so every started caller registers on the same generation.
        for _ in 0..20 {
            assert!(!release.load(Ordering::SeqCst), "leader must stay blocked until released");
            thread::sleep(Duration::from_millis(1));
        }
        release.store(true, Ordering::SeqCst);

        let mut leaders = 0_usize;
        for h in handles {
            let out = h.join().expect("thread join");
            assert_eq!(out.result, Ok(42));
            if out.executed {
                leaders += 1;
            }
        }
        assert_eq!(leaders, 1);
        assert_eq!(executions.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn leader_panic_releases_followers_and_frees_key() {
        use alloc::sync::Arc as StdArc;
        use core::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};

        let sf = StdArc::new(SingleFlight::<&'static str, usize, &'static str>::new());
        let entered = StdArc::new(AtomicBool::new(false));
        let release = StdArc::new(AtomicBool::new(false));
        let leader_sf = StdArc::clone(&sf);
        let leader_entered = StdArc::clone(&entered);
        let leader_release = StdArc::clone(&release);
        let leader = thread::spawn(move || {
            leader_sf.do_call("k", move || {
                leader_entered.store(true, AtomicOrdering::SeqCst);
                for _ in 0..5000 {
                    if leader_release.load(AtomicOrdering::SeqCst) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(1));
                }
                panic!("leader boom");
            })
        });
        wait_until(|| entered.load(AtomicOrdering::SeqCst), "leader entered");
        let follower_started = StdArc::new(AtomicBool::new(false));
        let follower_sf = StdArc::clone(&sf);
        let follower_signal = StdArc::clone(&follower_started);
        let follower = thread::spawn(move || {
            follower_signal.store(true, AtomicOrdering::SeqCst);
            follower_sf.do_call("k", || Ok(1_usize))
        });
        wait_until(|| follower_started.load(AtomicOrdering::SeqCst), "follower started");
        // Bounded settle while the leader stays blocked on the release flag,
        // so the follower registers on the panicking generation.
        for _ in 0..20 {
            thread::sleep(Duration::from_millis(1));
        }
        release.store(true, AtomicOrdering::SeqCst);
        assert!(leader.join().is_err(), "leader thread must unwind with its panic");
        assert!(follower.join().is_err(), "follower must panic with the stable leader-panic message");
        assert_eq!(sf.do_call("k", || Ok(7_usize)), Ok(7), "key is freed after a panicking generation");
    }
}
