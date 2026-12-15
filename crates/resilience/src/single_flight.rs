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

    #[test]
    fn single_flight_coalesces_concurrent_callers_for_same_key() {
        let sf = Arc::new(SingleFlight::<&'static str, usize, &'static str>::new());
        let executions = Arc::new(AtomicUsize::new(0));

        let mut handles = Vec::new();
        for _ in 0..8 {
            let sf_c = Arc::clone(&sf);
            let exec_c = Arc::clone(&executions);
            handles.push(thread::spawn(move || {
                sf_c.run_shared("user:42", || {
                    exec_c.fetch_add(1, Ordering::SeqCst);
                    thread::sleep(Duration::from_millis(25));
                    Ok(42)
                })
            }));
        }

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
        let leader_sf = StdArc::clone(&sf);
        let leader_entered = StdArc::clone(&entered);
        let leader = thread::spawn(move || {
            leader_sf.do_call("k", move || {
                leader_entered.store(true, AtomicOrdering::SeqCst);
                thread::sleep(Duration::from_millis(100));
                panic!("leader boom");
            })
        });
        while !entered.load(AtomicOrdering::SeqCst) {
            thread::sleep(Duration::from_millis(1));
        }
        let follower_sf = StdArc::clone(&sf);
        let follower = thread::spawn(move || follower_sf.do_call("k", || Ok(1_usize)));
        assert!(leader.join().is_err(), "leader thread must unwind with its panic");
        assert!(follower.join().is_err(), "follower must panic with the stable leader-panic message");
        assert_eq!(sf.do_call("k", || Ok(7_usize)), Ok(7), "key is freed after a panicking generation");
    }
}
