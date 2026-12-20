//! Lease-TTL idempotency leases with an injective canonical key form.
//!
//! Guards duplicate execution under concurrent storms: the first claimant
//! executes while late duplicates observe in-flight, and retries carrying
//! the same fingerprint replay the stored response.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;

use crate::error::ResilienceError;

/// Replay payload with HTTP status and response metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdempotentReplay {
    /// Original HTTP status code (for example `201`).
    pub status: u16,
    /// Original response body bytes.
    pub payload: alloc::vec::Vec<u8>,
    /// Original response headers/metadata (for example `location`).
    pub metadata: BTreeMap<String, String>,
}

/// Stored state for an idempotency key.
#[derive(Debug, Clone, PartialEq, Eq)]
enum IdempotencyEntry {
    InFlight { fingerprint: [u8; 32], expires_at_ms: u64 },
    Completed {
        fingerprint: [u8; 32],
        status: u16,
        response: alloc::vec::Vec<u8>,
        metadata: BTreeMap<String, String>,
        expires_at_ms: u64,
    },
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

/// Default maximum response payload cached in [`IdempotencyGuard`] (`1 MiB`).
pub const DEFAULT_MAX_IDEMPOTENCY_PAYLOAD_BYTES: usize = 1_048_576;

/// Non-claiming snapshot of a lease's liveness, returned by
/// [`IdempotencyGuard::peek_lease`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdempotencyLeasePeek {
    /// Whether the entry has completed (a replay is available).
    pub completed: bool,
    /// Wall-clock millisecond at which the entry expires.
    pub expires_at_ms: u64,
}

/// Lease-TTL idempotency guard preventing duplicate execution under concurrent storms.
#[derive(Debug, Clone)]
pub struct IdempotencyGuard {
    lease_ttl_ms: u64,
    completed_ttl_ms: Option<u64>,
    max_payload_bytes: usize,
    entries: BTreeMap<String, IdempotencyEntry>,
}

impl IdempotencyGuard {
 /// Creates an [`IdempotencyGuard`] with the given `lease_ttl_ms`.
    pub const fn new(lease_ttl_ms: u64) -> Self {
        Self {
            lease_ttl_ms,
            completed_ttl_ms: None,
            max_payload_bytes: DEFAULT_MAX_IDEMPOTENCY_PAYLOAD_BYTES,
            entries: BTreeMap::new(),
        }
    }

 /// Bounds the maximum response payload size stored for replay.
    #[must_use]
    pub const fn with_max_payload_bytes(mut self, max_payload_bytes: usize) -> Self {
        self.max_payload_bytes = max_payload_bytes;
        self
    }

 /// Sets the TTL applied to completed entries, independently of the lease TTL.
 ///
 /// # Examples
 ///
 /// ```
 /// use orion_resilience::IdempotencyGuard;
 ///
 /// let guard = IdempotencyGuard::new(1_000).with_completed_ttl_ms(60_000);
 /// assert!(guard.peek_lease("missing", 0).is_none());
 /// ```
    #[must_use]
    pub const fn with_completed_ttl_ms(mut self, completed_ttl_ms: u64) -> Self {
        self.completed_ttl_ms = Some(completed_ttl_ms);
        self
    }

 /// Returns the liveness snapshot for `key` without claiming or mutating it.
 ///
 /// # Examples
 ///
 /// ```
 /// use orion_resilience::IdempotencyGuard;
 ///
 /// let mut guard = IdempotencyGuard::new(1_000);
 /// assert_eq!(guard.acquire_replay("k", [1_u8; 32], 0), Ok(None));
 /// let peek = guard.peek_lease("k", 10).expect("in flight");
 /// assert!(!peek.completed);
 /// assert_eq!(peek.expires_at_ms, 1_000);
 /// ```
    #[must_use]
    pub fn peek_lease(&self, key: &str, now_ms: u64) -> Option<IdempotencyLeasePeek> {
        match self.entries.get(key) {
            Some(IdempotencyEntry::InFlight { expires_at_ms, .. }) if now_ms < *expires_at_ms => {
                Some(IdempotencyLeasePeek {
                    completed: false,
                    expires_at_ms: *expires_at_ms,
                })
            }
            Some(IdempotencyEntry::Completed { expires_at_ms, .. }) if now_ms < *expires_at_ms => {
                Some(IdempotencyLeasePeek {
                    completed: true,
                    expires_at_ms: *expires_at_ms,
                })
            }
            _ => None,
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
        self.acquire_replay(key, fingerprint, now_ms)
            .map(|opt| opt.map(|replay| replay.payload))
    }

 /// Acquires an execution lease for `key` and `fingerprint`, or returns the full cached [`IdempotentReplay`].
 ///
 /// # Errors
 ///
 /// Returns [`ResilienceError::IdempotencyInFlight`] or [`ResilienceError::IdempotencyConflict`].
    pub fn acquire_replay(
        &mut self,
        key: &str,
        fingerprint: [u8; 32],
        now_ms: u64,
    ) -> Result<Option<IdempotentReplay>, ResilienceError> {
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
                    status,
                    response,
                    metadata,
                    expires_at_ms,
                } if now_ms < *expires_at_ms => {
                    if *fp != fingerprint {
                        return Err(ResilienceError::IdempotencyConflict);
                    }
                    return Ok(Some(IdempotentReplay {
                        status: *status,
                        payload: response.clone(),
                        metadata: metadata.clone(),
                    }));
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

 /// Marks `key` completed and stores `response` with status `200` for future replays.
    pub fn complete(&mut self, key: &str, fingerprint: [u8; 32], response: alloc::vec::Vec<u8>, now_ms: u64) {
        self.complete_replay(
            key,
            fingerprint,
            IdempotentReplay {
                status: 200,
                payload: response,
                metadata: BTreeMap::new(),
            },
            now_ms,
        );
    }

 /// Marks `key` completed and stores a full [`IdempotentReplay`] (status, body, and metadata).
 ///
 /// Payloads exceeding `max_payload_bytes` release the in-flight lease without
 /// caching, and sensitive credential headers (`set-cookie`, `authorization`,
 /// `proxy-authorization`, `cookie`) are excluded from stored metadata.
    pub fn complete_replay(
        &mut self,
        key: &str,
        fingerprint: [u8; 32],
        replay: IdempotentReplay,
        now_ms: u64,
    ) {
        if replay.payload.len() > self.max_payload_bytes {
            self.release(key);
            return;
        }
        let metadata = replay
            .metadata
            .into_iter()
            .filter(|(name, _)| !is_sensitive_replay_header(name))
            .collect();
        self.entries.insert(
            String::from(key),
            IdempotencyEntry::Completed {
                fingerprint,
                status: replay.status,
                response: replay.payload,
                metadata,
                expires_at_ms: now_ms.saturating_add(self.completed_ttl_ms.unwrap_or(self.lease_ttl_ms)),
            },
        );
    }
}

fn is_sensitive_replay_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("set-cookie")
        || name.eq_ignore_ascii_case("authorization")
        || name.eq_ignore_ascii_case("proxy-authorization")
        || name.eq_ignore_ascii_case("cookie")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_preserves_status_and_metadata() {
        let mut guard = IdempotencyGuard::new(5_000);
        let fp = [9_u8; 32];
        assert_eq!(guard.acquire_replay("k1", fp, 100), Ok(None));
        let metadata = BTreeMap::from([
            (String::from("location"), String::from("/orders/42")),
            (String::from("etag"), String::from("\"v1\"")),
        ]);
        guard.complete_replay(
            "k1",
            fp,
            IdempotentReplay {
                status: 201,
                payload: b"{\"id\":42}".to_vec(),
                metadata: metadata.clone(),
            },
            110,
        );
        let replayed = guard
            .acquire_replay("k1", fp, 200)
            .expect("replay succeeds")
            .expect("cached entry exists");
        assert_eq!(replayed.status, 201);
        assert_eq!(replayed.payload, b"{\"id\":42}");
        assert_eq!(replayed.metadata, metadata);
    }

    #[test]
    fn replay_strips_sensitive_headers_and_skips_oversized_payloads() {
        let mut guard = IdempotencyGuard::new(5_000).with_max_payload_bytes(16);
        let fp = [3_u8; 32];
        assert_eq!(guard.acquire_replay("k-sec", fp, 100), Ok(None));
        let metadata = BTreeMap::from([
            (String::from("Set-Cookie"), String::from("sid=secret")),
            (String::from("Authorization"), String::from("Bearer secret")),
            (String::from("Proxy-Authorization"), String::from("Basic abc")),
            (String::from("Cookie"), String::from("a=b")),
            (String::from("location"), String::from("/orders/7")),
        ]);
        guard.complete_replay(
            "k-sec",
            fp,
            IdempotentReplay {
                status: 201,
                payload: b"ok".to_vec(),
                metadata,
            },
            110,
        );
        let replayed = guard
            .acquire_replay("k-sec", fp, 200)
            .expect("replay succeeds")
            .expect("cached entry exists");
        assert_eq!(replayed.metadata.len(), 1, "only non-sensitive headers stay");
        assert_eq!(replayed.metadata.get("location").map(String::as_str), Some("/orders/7"));

        assert_eq!(guard.acquire_replay("k-big", fp, 100), Ok(None));
        guard.complete_replay(
            "k-big",
            fp,
            IdempotentReplay {
                status: 200,
                payload: alloc::vec![b'x'; 32],
                metadata: BTreeMap::new(),
            },
            110,
        );
        assert_eq!(
            guard.acquire_replay("k-big", fp, 200),
            Ok(None),
            "oversized payload is not cached and releases lease",
        );
    }

    #[test]
    fn peek_reports_lease_and_completed_ttl_is_independent() {
        let mut guard = IdempotencyGuard::new(1_000).with_completed_ttl_ms(60_000);
        let fp = [5_u8; 32];
        assert_eq!(guard.acquire_replay("k", fp, 100), Ok(None));
        let inflight = guard.peek_lease("k", 200).expect("in flight");
        assert!(!inflight.completed);
        assert_eq!(inflight.expires_at_ms, 1_100, "lease expiry uses lease TTL");
        guard.complete("k", fp, b"done".to_vec(), 300);
        let done = guard.peek_lease("k", 400).expect("completed");
        assert!(done.completed);
        assert_eq!(done.expires_at_ms, 60_300, "completed expiry uses its own TTL");
        // Past the lease TTL the completed entry still replays…
        let replayed = guard.acquire_replay("k", fp, 2_000).expect("replay").expect("cached");
        assert_eq!(replayed.payload, b"done");
        // …and past the completed TTL the key can be claimed again.
        assert_eq!(guard.acquire_replay("k", fp, 61_000), Ok(None));
        assert!(guard.peek_lease("missing", 0).is_none());
    }
}
