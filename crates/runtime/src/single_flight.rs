//! Cooperative single-flight deduplication for cache loads.

use std::any::Any;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Condvar, Mutex};

enum FlightOutcome<R, E> {
    Done(Result<R, E>),
    LeaderPanicked,
    TypeMismatch,
}

enum FlightState {
    Running,
    Done(Box<dyn Any + Send + Sync>),
    Panicked,
}

struct Flight {
    state: Mutex<FlightState>,
    ready: Condvar,
}

impl std::fmt::Debug for Flight {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Flight").finish_non_exhaustive()
    }
}

/// Tracks in-flight keys so concurrent loads collapse onto one backend call.
#[derive(Debug, Default)]
pub struct SingleFlight {
    in_flight: Mutex<BTreeSet<String>>,
    flights: Mutex<BTreeMap<String, Arc<Flight>>>,
}

impl SingleFlight {
    /// Creates an empty tracker.
    #[must_use]
    pub fn new() -> Self {
        Self {
            in_flight: Mutex::new(BTreeSet::new()),
            flights: Mutex::new(BTreeMap::new()),
        }
    }

    /// Attempts to become the loader for `key`.
    ///
    /// Returns `true` for the first caller; concurrent callers observe `false`
    /// and must wait for the winner instead of querying the backend.
    pub fn try_acquire(&self, key: &str) -> bool {
        self.in_flight.lock().is_ok_and(|mut guard| guard.insert(String::from(key)))
    }

    /// Releases `key` after the winning load completes.
    pub fn release(&self, key: &str) {
        if let Ok(mut guard) = self.in_flight.lock() {
            guard.remove(key);
        }
    }

    /// Returns the number of keys currently loading.
    pub fn in_flight_count(&self) -> usize {
        self.in_flight.lock().map_or(0, |guard| guard.len())
    }

    /// Shares one execution per key among concurrent callers.
    ///
    /// The first caller for a key runs the closure; others wait for
    /// that run and receive its result without running their own.
    /// After completion the key is forgotten, so a later call runs
    /// the closure again.
    ///
    /// The closure runs under `catch_unwind` confined to this boundary:
    /// a leader panic is stored, waiting followers panic with a stable
    /// message (the leader re-raises its original payload). The same
    /// key must always be used with the same `R`/`E` types while a
    /// flight is running, and a leader must not re-enter `do_call` for
    /// its own key (self-deadlock, by design). Publication linearizes
    /// before the registry entry is forgotten, so no second execution
    /// can start while followers of this generation are still served.
    ///
    /// # Errors
    ///
    /// Returns the leader closure's error (cloned to followers).
    ///
    /// # Panics
    ///
    /// Panics if the leader panics (followers panic with a stable
    /// unnamed message; the leader resumes its original payload) or
    /// if a key is reused with incompatible result types. Poisoned
    /// locks are recovered: locked sections contain only infallible
    /// moves after the clone-inside-catch restructure.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_runtime::SingleFlight;
    ///
    /// let flight = SingleFlight::new();
    /// let loaded: Result<u32, String> = flight.do_call("orders:42", || Ok(7));
    /// assert_eq!(loaded, Ok(7));
    /// ```
    pub fn do_call<R, E, F>(&self, key: &str, f: F) -> Result<R, E>
    where
        R: Clone + Send + Sync + 'static,
        E: Clone + Send + Sync + 'static,
        F: FnOnce() -> Result<R, E>,
    {
        let (flight, leader) = {
            let mut flights = lock_flights(self);
            if let Some(existing) = flights.get(key) {
                (Arc::clone(existing), false)
            } else {
                let flight =
                    Arc::new(Flight { state: Mutex::new(FlightState::Running), ready: Condvar::new() });
                flights.insert(String::from(key), Arc::clone(&flight));
                (flight, true)
            }
        };
        if !leader {
            return match Self::await_flight(&flight) {
                FlightOutcome::Done(result) => result,
                FlightOutcome::LeaderPanicked => std::panic::resume_unwind(Box::new(String::from(
                    "single-flight leader panicked",
                ))),
                FlightOutcome::TypeMismatch => std::panic::resume_unwind(Box::new(String::from(
                    "single-flight key reused with incompatible result type",
                ))),
            };
        }
        // Clone inside the catch boundary: a panicking Clone becomes
        // the ordinary leader-panic path, and every later locked
        // section contains only infallible moves (poison recovery in
        // the lock helpers is sound for the same reason).
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let result = f();
            let stored = Box::new(result.clone());
            (stored, result)
        }));
        let mut state = lock_slot(&flight);
        match outcome {
            Ok((stored, result)) => {
                *state = FlightState::Done(stored);
                flight.ready.notify_all();
                drop(state);
                self.forget_flight(key, &flight);
                result
            }
            Err(payload) => {
                *state = FlightState::Panicked;
                flight.ready.notify_all();
                drop(state);
                self.forget_flight(key, &flight);
                std::panic::resume_unwind(payload)
            }
        }
    }

    fn forget_flight(&self, key: &str, flight: &Arc<Flight>) {
        let mut flights = lock_flights(self);
        if flights.get(key).is_some_and(|current| Arc::ptr_eq(current, flight)) {
            flights.remove(key);
        }
    }

    fn await_flight<R, E>(flight: &Flight) -> FlightOutcome<R, E>
    where
        R: Clone + Send + Sync + 'static,
        E: Clone + Send + Sync + 'static,
    {
        let mut state = lock_slot(flight);
        loop {
            match &*state {
                FlightState::Running => {
                    state = match flight.ready.wait(state) {
                        Ok(guard) => guard,
                        Err(poisoned) => poisoned.into_inner(),
                    };
                }
                FlightState::Done(stored) => {
                    return match stored.downcast_ref::<Result<R, E>>() {
                        Some(result) => FlightOutcome::Done(result.clone()),
                        None => FlightOutcome::TypeMismatch,
                    };
                }
                FlightState::Panicked => return FlightOutcome::LeaderPanicked,
            }
        }
    }

}

fn lock_flights(single: &SingleFlight) -> std::sync::MutexGuard<'_, BTreeMap<String, Arc<Flight>>> {
    match single.flights.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn lock_slot(flight: &Flight) -> std::sync::MutexGuard<'_, FlightState> {
    match flight.state.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}
