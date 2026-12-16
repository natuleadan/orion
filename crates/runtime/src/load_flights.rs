//! Shared load-flight registry coalescing concurrent cache loads by key.
//!
//! One leader runs the loader; followers await the leader's published
//! result through std wakers, so this crate stays executor-agnostic.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use orion_contracts::DomainError;

/// Shared in-flight load registry coalescing concurrent cache loads by key.
///
/// One leader runs the loader; followers await the leader's published
/// result (success or error) without ever running their own loader. The
/// flight is forgotten once published, so the next miss starts a new
/// flight. Dropping the leader guard without publishing (leader panic)
/// closes the flight and followers observe a closed-flight error instead
/// of hanging. Implemented with std wakers so the runtime stays
/// executor-agnostic (no tokio dependency in this crate).
#[derive(Debug, Default)]
pub struct LoadFlights {
    inner: Arc<Mutex<BTreeMap<String, Arc<FlightCell>>>>,
}

#[derive(Debug, Default)]
struct FlightCellState {
    result: Option<Result<Vec<u8>, DomainError>>,
    closed: bool,
    wakers: Vec<std::task::Waker>,
}

/// One in-flight load: published outcome plus registered follower wakers.
#[derive(Debug, Default)]
pub(crate) struct FlightCell {
    state: Mutex<FlightCellState>,
}

/// Role assigned to a `get_or_load` caller by [`LoadFlights::begin`].
pub(crate) enum LoadBegin {
    /// This caller runs the loader and must publish through the guard.
    Leader(LoadGuard),
    /// Another caller is loading; await its published result.
    Follower(Arc<FlightCell>),
}

/// Leader handle publishing the load outcome to followers exactly once.
pub(crate) struct LoadGuard {
    flights: Arc<LoadFlights>,
    key: String,
    cell: Arc<FlightCell>,
    published: bool,
}

impl std::fmt::Debug for LoadGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoadGuard").field("key", &self.key).finish_non_exhaustive()
    }
}

impl LoadFlights {
    /// Creates an empty load-flight registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock_inner(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Arc<FlightCell>>> {
        self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Joins the flight for `key` as leader, or follows the running leader.
    pub(crate) fn begin(&self, key: &str) -> LoadBegin {
        let mut flights = self.lock_inner();
        if let Some(cell) = flights.get(key) {
            return LoadBegin::Follower(Arc::clone(cell));
        }
        let cell = Arc::new(FlightCell::default());
        flights.insert(String::from(key), Arc::clone(&cell));
        LoadBegin::Leader(LoadGuard { flights: Arc::new(self.clone_inner()), key: String::from(key), cell, published: false })
    }

    fn clone_inner(&self) -> Self {
        Self { inner: Arc::clone(&self.inner) }
    }

    fn forget(&self, key: &str) {
        // Recover the poisoned guard like every other lock site here: a
        // poisoned registry must never wedge a key on a stale flight.
        self.lock_inner().remove(key);
    }
}

impl LoadGuard {
    /// Publishes the leader outcome to followers and forgets the flight.
    pub(crate) fn publish(mut self, result: Result<Vec<u8>, DomainError>) {
        self.published = true;
        // Wake outside the cell lock: a waker may poll inline (re-entrant),
        // which would deadlock on the non-reentrant mutex.
        let wakers = {
            let mut state = self.cell.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            state.result = Some(result);
            std::mem::take(&mut state.wakers)
        };
        for waker in wakers {
            waker.wake();
        }
        self.flights.forget(&self.key);
    }
}

impl Drop for LoadGuard {
    fn drop(&mut self) {
        if !self.published {
            let wakers = {
                let mut state = self.cell.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                state.closed = true;
                std::mem::take(&mut state.wakers)
            };
            for waker in wakers {
                waker.wake();
            }
            self.flights.forget(&self.key);
        }
    }
}

/// Awaits a follower's flight outcome without any executor-specific channel.
pub(crate) async fn await_flight(cell: &FlightCell) -> Result<Vec<u8>, DomainError> {
    std::future::poll_fn(|cx| {
        let mut state = cell.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(result) = &state.result {
            return std::task::Poll::Ready(result.clone());
        }
        if state.closed {
            return std::task::Poll::Ready(Err(DomainError::new(
                orion_contracts::ErrorKind::Unavailable,
                "CACHE_LOAD_CLOSED",
                "cache load flight closed",
            )));
        }
        if !state.wakers.iter().any(|waker| waker.will_wake(cx.waker())) {
            state.wakers.push(cx.waker().clone());
        }
        std::task::Poll::Pending
    })
    .await
}

#[cfg(test)]
mod load_flight_tests {
    use super::*;

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test runtime")
            .block_on(future)
    }

    #[test]
    fn leader_drop_closes_flight_for_followers() {
        let flights = LoadFlights::new();
        let LoadBegin::Leader(guard) = flights.begin("k") else {
            panic!("first caller leads");
        };
        let cell = Arc::clone(&guard.cell);
        drop(guard);
        let err = block_on(await_flight(&cell)).expect_err("closed flight errors");
        assert_eq!(err.code(), "CACHE_LOAD_CLOSED");
    }

    #[test]
    fn publish_shares_leader_error_with_followers() {
        let flights = LoadFlights::new();
        let LoadBegin::Leader(guard) = flights.begin("k") else {
            panic!("first caller leads");
        };
        let LoadBegin::Follower(cell) = flights.begin("k") else {
            panic!("second caller follows");
        };
        let boom = DomainError::new(orion_contracts::ErrorKind::Internal, "BOOM", "boom");
        guard.publish(Err(boom));
        let err = block_on(await_flight(&cell)).expect_err("follower sees leader error");
        assert_eq!(err.code(), "BOOM");
    }
}
