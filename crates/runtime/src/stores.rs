//! Production port implementations: rate-limit, idempotency, single-node lock.
//!
//! These back the `*Store`/`DistributedLockPort` contracts on `std` hosts
//! for use by the pipeline and by tests alike.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use orion_contracts::{
    BoxFuture, DistributedLockPort, DomainError, ErrorKind, IdempotencyStore, RateLimitStore,
    StoredIdempotencyReplay,
};

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |elapsed| {
        u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
    })
}

/// In-memory [`RateLimitStore`] with per-key fixed windows.
#[derive(Debug, Default)]
pub struct InMemoryRateLimitStore {
    state: Mutex<RateWindows>,
    max_entries: usize,
}

#[derive(Debug, Default)]
struct RateWindows {
    windows: BTreeMap<String, (u64, u64)>,
    order: std::collections::VecDeque<String>,
}

impl InMemoryRateLimitStore {
    /// Creates an empty store (unbounded distinct keys).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Caps distinct tracked keys, evicting the oldest-inserted
    /// window when the cap is exceeded (`0` remains unbounded for
    /// explicitly opted-in legacy behavior; prefer a positive cap).
    #[must_use]
    pub fn with_max_entries(mut self, max_entries: usize) -> Self {
        self.max_entries = max_entries;
        self
    }
}

impl RateLimitStore for InMemoryRateLimitStore {
    fn increment<'a>(
        &'a self,
        key: &'a str,
        window_ms: u64,
    ) -> BoxFuture<'a, Result<u64, DomainError>> {
        Box::pin(async move {
            let now = now_ms();
            let mut state = self.state.lock().map_err(|_lock| {
                DomainError::new(ErrorKind::Internal, "RATE_STORE_LOCK", "rate store poisoned")
            })?;
            if !state.windows.contains_key(key) {
                if self.max_entries > 0 {
                    while state.windows.len() >= self.max_entries {
                        let Some(oldest) = state.order.pop_front() else {
                            break;
                        };
                        state.windows.remove(&oldest);
                    }
                }
                state.order.push_back(key.to_string());
            }
            let entry = state.windows.entry(key.to_string()).or_insert((now, 0));
            if now.saturating_sub(entry.0) >= window_ms.max(1) {
                *entry = (now, 0);
            }
            entry.1 = entry.1.saturating_add(1);
            Ok(entry.1)
        })
    }
}

#[derive(Debug, Clone)]
struct IdempotencyLease {
    expires_at_ms: u64,
    completed: Option<StoredIdempotencyReplay>,
}

/// In-memory [`IdempotencyStore`] with TTL leases and completion records.
#[derive(Debug, Default)]
pub struct InMemoryIdempotencyStore {
    leases: Mutex<BTreeMap<String, IdempotencyLease>>,
}

impl InMemoryIdempotencyStore {
    /// Creates an empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

fn idempotency_lock_error() -> DomainError {
    DomainError::new(ErrorKind::Internal, "IDEMPOTENCY_LOCK", "store poisoned")
}

impl IdempotencyStore for InMemoryIdempotencyStore {
    fn try_claim<'a>(
        &'a self,
        key: &'a str,
        ttl_ms: u64,
    ) -> BoxFuture<'a, Result<bool, DomainError>> {
        Box::pin(async move {
            let now = now_ms();
            let mut leases = self.leases.lock().map_err(|_lock| idempotency_lock_error())?;
            if let Some(lease) = leases.get(key) && now < lease.expires_at_ms {
                return Ok(false);
            }
            leases.insert(
                key.to_string(),
                IdempotencyLease {
                    expires_at_ms: now.saturating_add(ttl_ms.max(1)),
                    completed: None,
                },
            );
            Ok(true)
        })
    }

    fn get<'a>(
        &'a self,
        key: &'a str,
    ) -> BoxFuture<'a, Result<Option<StoredIdempotencyReplay>, DomainError>> {
        Box::pin(async move {
            let now = now_ms();
            let leases = self.leases.lock().map_err(|_lock| idempotency_lock_error())?;
            Ok(match leases.get(key) {
                Some(lease) if now < lease.expires_at_ms => lease.completed.clone(),
                _ => None,
            })
        })
    }

    fn complete<'a>(
        &'a self,
        key: &'a str,
        replay: StoredIdempotencyReplay,
        ttl_ms: u64,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move {
            let now = now_ms();
            let mut leases = self.leases.lock().map_err(|_lock| idempotency_lock_error())?;
            leases.insert(
                key.to_string(),
                IdempotencyLease {
                    expires_at_ms: now.saturating_add(ttl_ms.max(1)),
                    completed: Some(replay),
                },
            );
            Ok(())
        })
    }

    fn release<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move {
            let mut leases = self.leases.lock().map_err(|_lock| idempotency_lock_error())?;
            if matches!(leases.get(key), Some(IdempotencyLease { completed: None, .. })) {
                let _ignored = leases.remove(key);
            }
            Ok(())
        })
    }
}

type LockEntry = (u64, std::time::Instant);
type LockState = (u64, std::collections::BTreeMap<String, LockEntry>);

/// Single-node [`DistributedLockPort`]: mutually exclusive per lock name with TTL and fencing tokens.
#[derive(Debug, Default)]
pub struct SingleNodeLock {
    state: Mutex<LockState>,
}

impl SingleNodeLock {
    /// Creates an unlocked instance.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl DistributedLockPort for SingleNodeLock {
    fn try_acquire<'a>(
        &'a self,
        lock_name: &'a str,
        ttl_ms: u64,
    ) -> BoxFuture<'a, Result<Option<u64>, DomainError>> {
        Box::pin(async move {
            let now = std::time::Instant::now();
            let mut state = self.state.lock().map_err(|_lock| {
                DomainError::new(ErrorKind::Internal, "LOCK_POISONED", "lock poisoned")
            })?;
            if let Some((_, expires_at)) = state.1.get(lock_name)
                && now < *expires_at
            {
                return Ok(None);
            }
            state.0 = state.0.wrapping_add(1);
            let token = state.0;
            let expires_at = now + std::time::Duration::from_millis(ttl_ms);
            state.1.insert(lock_name.to_string(), (token, expires_at));
            Ok(Some(token))
        })
    }

    fn release<'a>(
        &'a self,
        lock_name: &'a str,
        fencing_token: u64,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move {
            let mut state = self.state.lock().map_err(|_lock| {
                DomainError::new(ErrorKind::Internal, "LOCK_POISONED", "lock poisoned")
            })?;
            match state.1.get(lock_name) {
                Some((token, _)) if *token == fencing_token => {
                    let _ = state.1.remove(lock_name);
                    Ok(())
                }
                _ => Err(DomainError::new(
                    ErrorKind::Conflict,
                    "LOCK_NOT_HELD",
                    "fencing token mismatch",
                )),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::future::Future;
    use core::task::{Context, Poll, Waker};

    fn block_on<F: Future>(future: F) -> F::Output {
        let mut future = Box::pin(future);
        let waker = Waker::noop();
        let mut context = Context::from_waker(waker);
        match future.as_mut().poll(&mut context) {
            Poll::Ready(output) => output,
            Poll::Pending => panic!("store future must be immediately ready"),
        }
    }

    #[test]
    fn rate_store_counts_inside_one_window() {
        let store = InMemoryRateLimitStore::new();
        let n = block_on(store.increment("k", 60_000)).expect("inc");
        let m = block_on(store.increment("k", 60_000)).expect("inc");
        assert_eq!((n, m), (1, 2));
    }

    #[test]
    fn idempotency_claim_is_exclusive_until_ttl() {
        let store = InMemoryIdempotencyStore::new();
        assert!(block_on(store.try_claim("k", 60_000)).expect("claim"));
        assert!(!block_on(store.try_claim("k", 60_000)).expect("reclaim"));
    }

    #[test]
    fn idempotency_completion_roundtrip_and_release_semantics() {
        let store = InMemoryIdempotencyStore::new();
        assert!(block_on(store.try_claim("k", 60_000)).expect("claim"));
        assert!(block_on(store.get("k")).expect("get").is_none(), "in flight has no record");
        let replay = StoredIdempotencyReplay {
            fingerprint: [9_u8; 32],
            status: 201,
            payload: b"created".to_vec(),
            metadata: BTreeMap::from([(String::from("location"), String::from("/x/1"))]),
        };
        block_on(store.complete("k", replay.clone(), 60_000)).expect("complete");
        assert_eq!(block_on(store.get("k")).expect("get"), Some(replay));
        block_on(store.release("k")).expect("release");
        assert!(block_on(store.get("k")).expect("get").is_some(), "release keeps completed");
        assert!(block_on(store.try_claim("k2", 60_000)).expect("claim2"));
        block_on(store.release("k2")).expect("release2");
        assert!(block_on(store.try_claim("k2", 60_000)).expect("reclaim after release"));
    }

    #[test]
    fn single_node_lock_grants_and_releases() {
        let lock = SingleNodeLock::new();
        let token = block_on(lock.try_acquire("cron", 1_000))
            .expect("acquire")
            .expect("token");
        assert!(
            block_on(lock.try_acquire("cron", 1_000))
                .expect("second acquire")
                .is_none(),
            "held lock must exclude concurrent acquirer"
        );
        assert!(block_on(lock.release("cron", token.wrapping_add(1))).is_err());
        assert!(block_on(lock.release("cron", token)).is_ok());
        assert!(block_on(lock.release("cron", token)).is_err());
    }
}
