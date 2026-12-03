//! Lease-TTL idempotency leases with an injective canonical key form.
//!
//! Guards duplicate execution under concurrent storms: the first claimant
//! executes while late duplicates observe in-flight, and retries carrying
//! the same fingerprint replay the stored response.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;

use crate::error::ResilienceError;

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
