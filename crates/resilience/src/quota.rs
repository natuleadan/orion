//! Dynamic bandwidth quotas, O(1) stream memory budgets, rate limiting, idempotency, and reconnect.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;

use crate::error::ResilienceError;

/// Dynamic per-second bandwidth quota (`u64` bytes/sec) preventing egress/ingress saturation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BandwidthQuota {
    bytes_per_sec: u64,
    window_start_ms: u64,
    used_in_window: u64,
}

impl BandwidthQuota {
 /// Creates a [`BandwidthQuota`] with an initial dynamic cap in bytes/sec.
    pub const fn new(bytes_per_sec: u64) -> Self {
        Self {
            bytes_per_sec,
            window_start_ms: 0,
            used_in_window: 0,
        }
    }

 /// Dynamically updates the throughput limit (e.g. from `100 KiB/s` to `1 GiB/s`).
    pub const fn set_bytes_per_sec(&mut self, bytes_per_sec: u64) {
        self.bytes_per_sec = bytes_per_sec;
    }

 /// Consumes `bytes` at `now_ms`, rejecting if the current 1s window would overflow.
 ///
 /// # Errors
 ///
 /// Returns [`ResilienceError::BandwidthExceeded`] if `bytes` exceeds the remaining quota.
    pub const fn try_consume(&mut self, bytes: u64, now_ms: u64) -> Result<(), ResilienceError> {
        if now_ms.saturating_sub(self.window_start_ms) >= 1_000 {
            self.window_start_ms = now_ms;
            self.used_in_window = 0;
        }
        let Some(next) = self.used_in_window.checked_add(bytes) else {
            return Err(ResilienceError::BandwidthExceeded);
        };
        if next > self.bytes_per_sec {
            return Err(ResilienceError::BandwidthExceeded);
        }
        self.used_in_window = next;
        Ok(())
    }
}

/// O(1) streaming RAM budget enforcing bounded in-flight buffering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamMemoryBudget {
    max_bytes: u64,
    in_use: u64,
}

impl StreamMemoryBudget {
 /// Creates a [`StreamMemoryBudget`] with a strict `max_bytes` ceiling.
    pub const fn new(max_bytes: u64) -> Self {
        Self {
            max_bytes,
            in_use: 0,
        }
    }

 /// Reserves `bytes` from the stream RAM budget.
 ///
 /// # Errors
 ///
 /// Returns [`ResilienceError::MemoryBudgetExceeded`] if `in_use + bytes > max_bytes`.
    pub const fn try_reserve(&mut self, bytes: u64) -> Result<(), ResilienceError> {
        let Some(next) = self.in_use.checked_add(bytes) else {
            return Err(ResilienceError::MemoryBudgetExceeded);
        };
        if next > self.max_bytes {
            return Err(ResilienceError::MemoryBudgetExceeded);
        }
        self.in_use = next;
        Ok(())
    }

 /// Releases `bytes` back to the budget.
    pub const fn release(&mut self, bytes: u64) {
        self.in_use = self.in_use.saturating_sub(bytes);
    }

 /// Returns currently reserved bytes.
    pub const fn in_use(self) -> u64 {
        self.in_use
    }
}

/// Reaction of a stream consumer when its memory budget is exhausted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "closed backpressure policy")]
pub enum StreamBackpressure {
    /// Reject the new reservation without changing the budget (`Pause`).
    Defer,
    /// Free an equivalent older reservation before retrying (`DropOldest`).
    ReleaseOldest,
}

impl StreamBackpressure {
    /// Applies this policy to `budget` for `bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`ResilienceError::MemoryBudgetExceeded`] when the reservation
    /// cannot be satisfied even after the configured release.
    pub fn apply(self, budget: &mut StreamMemoryBudget, bytes: u64) -> Result<(), ResilienceError> {
        if matches!(self, Self::ReleaseOldest) {
            budget.release(bytes);
        }
        budget.try_reserve(bytes)
    }
}

/// Fixed-window in-memory rate limiter.
#[derive(Debug, Clone)]
pub struct RateLimiter {
    limit: u32,
    window_ms: u64,
    buckets: BTreeMap<String, (u64, u32)>,
}

impl RateLimiter {
 /// Creates a [`RateLimiter`] allowing `limit` requests per `window_ms`.
    pub const fn new(limit: u32, window_ms: u64) -> Self {
        Self {
            limit,
            window_ms,
            buckets: BTreeMap::new(),
        }
    }

 /// Checks and consumes one permit for `key` at `now_ms`.
 ///
 /// # Errors
 ///
 /// Returns [`ResilienceError::RateLimited`] when the window quota is exhausted.
    pub fn check_and_consume(&mut self, key: &str, now_ms: u64) -> Result<u32, ResilienceError> {
        let entry = self
            .buckets
            .entry(String::from(key))
            .or_insert((now_ms, 0));
        if now_ms.saturating_sub(entry.0) >= self.window_ms {
            *entry = (now_ms, 0);
        }
        if entry.1 >= self.limit {
            return Err(ResilienceError::RateLimited);
        }
        entry.1 += 1;
        Ok(self.limit - entry.1)
    }
}

/// Progressive brute-force protector keyed by `(endpoint, actor)`.
#[derive(Debug, Clone)]
pub struct BruteForceProtector {
    max_failures: u32,
    base_lock_ms: u64,
    entries: BTreeMap<String, (u32, u64)>,
}

impl BruteForceProtector {
 /// Creates a [`BruteForceProtector`].
    pub const fn new(max_failures: u32, base_lock_ms: u64) -> Self {
        Self {
            max_failures,
            base_lock_ms,
            entries: BTreeMap::new(),
        }
    }

 /// Checks whether `(endpoint, actor)` is currently locked out at `now_ms`.
 ///
 /// # Errors
 ///
 /// Returns [`ResilienceError::BruteForceLocked`] while locked.
    pub fn check(&self, endpoint: &str, actor: &str, now_ms: u64) -> Result<(), ResilienceError> {
        let key = alloc::format!("{endpoint}|{actor}");
        if let Some(&(_, until_ms)) = self.entries.get(&key)
            && now_ms < until_ms
        {
            return Err(ResilienceError::BruteForceLocked);
        }
        Ok(())
    }

 /// Records a failed authentication attempt.
    pub fn record_failure(&mut self, endpoint: &str, actor: &str, now_ms: u64) {
        let key = alloc::format!("{endpoint}|{actor}");
        let entry = self.entries.entry(key).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(1);
        if entry.0 >= self.max_failures {
            let exp = entry.0.saturating_sub(self.max_failures).min(6);
            let lock = self.base_lock_ms.saturating_mul(1_u64 << exp);
            entry.1 = now_ms.saturating_add(lock);
        }
    }

 /// Clears failure history upon successful authentication.
    pub fn record_success(&mut self, endpoint: &str, actor: &str) {
        let key = alloc::format!("{endpoint}|{actor}");
        self.entries.remove(&key);
    }
}

/// Stored state for an idempotency key.
#[derive(Debug, Clone, PartialEq, Eq)]
enum IdempotencyEntry {
    InFlight { fingerprint: [u8; 32], expires_at_ms: u64 },
    Completed { fingerprint: [u8; 32], response: alloc::vec::Vec<u8>, expires_at_ms: u64 },
}

/// Five-field idempotency key with an injective, length-prefixed canonical form.
///
/// # Examples
///
/// ```
/// use orion_resilience::IdempotencyKey;
///
/// let key = IdempotencyKey::new("POST", "/orders", "tenant", "user", [7_u8; 32]);
/// assert!(key.canonical().contains("6:tenant"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdempotencyKey {
    /// HTTP method.
    pub method: String,
    /// Request path.
    pub path: String,
    /// Tenant identifier.
    pub tenant: String,
    /// Subject identifier.
    pub subject: String,
    /// Hash of the canonical request body.
    pub body_hash: [u8; 32],
}

impl IdempotencyKey {
    /// Builds a key from its five fields.
    #[must_use]
    pub fn new(
        method: &str,
        path: &str,
        tenant: &str,
        subject: &str,
        body_hash: [u8; 32],
    ) -> Self {
        Self {
            method: String::from(method),
            path: String::from(path),
            tenant: String::from(tenant),
            subject: String::from(subject),
            body_hash,
        }
    }

    /// Returns the length-prefixed canonical representation.
    #[must_use]
    pub fn canonical(&self) -> String {
        format!(
            "{}:{}|{}:{}|{}:{}|{}:{}|32:{:?}",
            self.method.len(),
            self.method,
            self.path.len(),
            self.path,
            self.tenant.len(),
            self.tenant,
            self.subject.len(),
            self.subject,
            self.body_hash
        )
    }
}

/// RAII release of an in-flight idempotency lease.
///
/// # Examples
///
/// ```
/// use orion_resilience::{IdempotencyGuard, IdempotencyPermit};
///
/// let mut guard = IdempotencyGuard::new(1_000);
/// let permit = IdempotencyPermit::new(&mut guard, "key");
/// permit.release_now();
/// ```
#[derive(Debug)]
pub struct IdempotencyPermit<'a> {
    guard: &'a mut IdempotencyGuard,
    key: String,
}

impl<'a> IdempotencyPermit<'a> {
    /// Binds a permit to `key` in `guard`; dropping it releases the lease.
    #[must_use]
    pub fn new(guard: &'a mut IdempotencyGuard, key: &str) -> Self {
        Self {
            guard,
            key: String::from(key),
        }
    }

    /// Releases the lease explicitly before the end of scope.
    pub fn release_now(self) {
        self.guard.release(&self.key);
    }
}

impl Drop for IdempotencyPermit<'_> {
    fn drop(&mut self) {
        self.guard.release(&self.key);
    }
}

/// Lease-TTL idempotency guard preventing duplicate execution under concurrent storms.
#[derive(Debug, Clone)]
pub struct IdempotencyGuard {
    lease_ttl_ms: u64,
    entries: BTreeMap<String, IdempotencyEntry>,
}

impl IdempotencyGuard {
 /// Creates an [`IdempotencyGuard`] with the given `lease_ttl_ms`.
    pub const fn new(lease_ttl_ms: u64) -> Self {
        Self {
            lease_ttl_ms,
            entries: BTreeMap::new(),
        }
    }

 /// Acquires an execution lease for `key` and `fingerprint`, or returns a cached response.
 ///
 /// # Errors
 ///
 /// Returns [`ResilienceError::IdempotencyInFlight`] or [`ResilienceError::IdempotencyConflict`].
    pub fn acquire(
        &mut self,
        key: &str,
        fingerprint: [u8; 32],
        now_ms: u64,
    ) -> Result<Option<alloc::vec::Vec<u8>>, ResilienceError> {
        if let Some(existing) = self.entries.get(key) {
            match existing {
                IdempotencyEntry::InFlight {
                    fingerprint: fp,
                    expires_at_ms,
                } if now_ms < *expires_at_ms => {
                    if *fp != fingerprint {
                        return Err(ResilienceError::IdempotencyConflict);
                    }
                    return Err(ResilienceError::IdempotencyInFlight);
                }
                IdempotencyEntry::Completed {
                    fingerprint: fp,
                    response,
                    expires_at_ms,
                } if now_ms < *expires_at_ms => {
                    if *fp != fingerprint {
                        return Err(ResilienceError::IdempotencyConflict);
                    }
                    return Ok(Some(response.clone()));
                }
                _ => {}
            }
        }
        self.entries.insert(
            String::from(key),
            IdempotencyEntry::InFlight {
                fingerprint,
                expires_at_ms: now_ms.saturating_add(self.lease_ttl_ms),
            },
        );
        Ok(None)
    }

 /// Acquires a lease using the canonical form of a five-field key.
 ///
 /// # Errors
 ///
 /// Returns [`ResilienceError::IdempotencyInFlight`] or
 /// [`ResilienceError::IdempotencyConflict`], like [`Self::acquire`].
 ///
 /// # Examples
 ///
 /// ```
 /// use orion_resilience::{IdempotencyGuard, IdempotencyKey};
 ///
 /// let mut guard = IdempotencyGuard::new(1_000);
 /// let key = IdempotencyKey::new("POST", "/orders", "t1", "u1", [1_u8; 32]);
 /// assert!(guard.acquire_key(&key, [1_u8; 32], 0).is_ok());
 /// ```
    pub fn acquire_key(
        &mut self,
        key: &IdempotencyKey,
        fingerprint: [u8; 32],
        now_ms: u64,
    ) -> Result<Option<alloc::vec::Vec<u8>>, ResilienceError> {
        self.acquire(&key.canonical(), fingerprint, now_ms)
    }

 /// Releases an in-flight lease without touching a completed response.
 ///
 /// # Examples
 ///
 /// ```
 /// use orion_resilience::IdempotencyGuard;
 ///
 /// let mut guard = IdempotencyGuard::new(1_000);
 /// guard.release("missing");
 /// ```
    pub fn release(&mut self, key: &str) {
        if matches!(
            self.entries.get(key),
            Some(IdempotencyEntry::InFlight { .. })
        ) {
            let _ = self.entries.remove(key);
        }
    }

 /// Marks `key` completed and stores `response` for future replays.
    pub fn complete(&mut self, key: &str, fingerprint: [u8; 32], response: alloc::vec::Vec<u8>, now_ms: u64) {
        self.entries.insert(
            String::from(key),
            IdempotencyEntry::Completed {
                fingerprint,
                response,
                expires_at_ms: now_ms.saturating_add(self.lease_ttl_ms),
            },
        );
    }
}

/// Deterministic exponential-backoff reconnection state machine (`wasm32`/`no_std` safe).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconnectStateMachine {
    base_delay_ms: u64,
    max_delay_ms: u64,
    max_attempts: u32,
    attempts: u32,
}

impl ReconnectStateMachine {
 /// Creates a new [`ReconnectStateMachine`].
    pub const fn new(base_delay_ms: u64, max_delay_ms: u64, max_attempts: u32) -> Self {
        Self {
            base_delay_ms,
            max_delay_ms,
            max_attempts,
            attempts: 0,
        }
    }

 /// Advances attempt counter and returns the next capped backoff delay in milliseconds.
    pub const fn next_delay_ms(&mut self) -> Option<u64> {
        if self.attempts >= self.max_attempts {
            return None;
        }
        let shift = if self.attempts > 30 { 30 } else { self.attempts };
        self.attempts += 1;
        let raw = self.base_delay_ms.saturating_mul(1_u64 << shift);
        Some(if raw > self.max_delay_ms { self.max_delay_ms } else { raw })
    }

 /// Returns `true` while another reconnection attempt is still allowed.
    pub const fn has_budget(&self) -> bool {
        self.attempts < self.max_attempts
    }

 /// Resets attempt counter after a healthy connection.
    pub const fn reset(&mut self) {
        self.attempts = 0;
    }
}
