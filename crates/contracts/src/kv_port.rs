//! Byte-oriented external KV connection port.

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::error::DomainError;
use crate::ports::BoxFuture;

/// Byte-oriented key/value connection port supplied by the consumer.
///
/// This is the connection seam for opt-in external KV storage: the
/// concrete network KV client lives in consumer code; the core
/// defines only the operations the store adapters need.
/// Implementations must be bounded-blocking (callers may hold
/// other locks), must never panic, must never fabricate hits on
/// failure (errors are typed `Err` — adapters decide degradation
/// policy), and must honor `ttl_ms` (`0` means no expiry).
///
/// Error-kind taxonomy (adapters degrade only on transient kinds):
/// connection down / unavailable / timed out ⇒ `Unavailable` or
/// `Timeout`; lock poisoning inside the connection ⇒ `Internal`.
/// Permanent rejections (oversized values, wrong type, auth) use
/// `InvalidInput` / `Unauthorized` / `Forbidden` and are never
/// degraded over.
///
/// Values and counters share one namespace on a real connection:
/// connections must surface type collisions as errors rather than
/// silently separating them, and compositions namespace keys by
/// purpose. The in-memory reference implementation used in tests
/// keeps them disjoint by design. `incr` windows are per-key,
/// fixed at creation (increments never extend them), and must be
/// constant for a given key; a `window_ms` of zero is treated as
/// 1 ms by conforming implementations.
///
/// # Panics
///
/// Implementations must not panic; adapters do not isolate
/// connection panics.
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
pub trait KvConnectionPort: Send + Sync {
 /// Fetches `key`, honoring its TTL.
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] when the connection fails.
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, DomainError>>;

 /// Stores `value` under `key` with a TTL in milliseconds (`0` = persist).
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] when the connection fails or the value
 /// exceeds the connection's size budget.
    fn set<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
        ttl_ms: u64,
    ) -> BoxFuture<'a, Result<(), DomainError>>;

 /// Removes `key`, reporting `true` when an entry was present.
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] when the connection fails.
    fn delete<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<bool, DomainError>>;

 /// Increments `key` within a fixed `window_ms` window and returns
 /// the updated count (first call in a window returns 1, including
 /// after the previous window expired). Implementations should
 /// increment atomically where the backend supports it; backends
 /// without an atomic increment must document read-modify-write
 /// semantics instead of claiming atomicity. The window for a
 /// given key must be constant across calls and is never extended
 /// by later increments. A non-numeric existing value is a typed
 /// `InvalidInput` error, never a fabricated reset.
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] when the connection fails.
    fn incr<'a>(
        &'a self,
        key: &'a str,
        window_ms: u64,
    ) -> BoxFuture<'a, Result<u64, DomainError>>;

 /// Deletes every key starting with `prefix`; returns the count removed.
 ///
 /// The count is returned only on complete success: an `Err` may
 /// mean only some keys were deleted (partial deletion), and
 /// callers treat prefix invalidation as safely re-drivable.
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] when the connection fails or prefix
 /// deletion is unsupported by the underlying client.
    fn delete_prefix<'a>(
        &'a self,
        prefix: &'a str,
    ) -> BoxFuture<'a, Result<u64, DomainError>>;

 /// Fetches many keys in one pipelined call, preserving request order.
 ///
 /// The default implementation issues one `get` per key; pipelining
 /// connections override it. The batch fails as a whole: no partial
 /// vector is returned on error.
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] when the connection fails.
    fn get_many<'a>(
        &'a self,
        keys: &'a [&'a str],
    ) -> BoxFuture<'a, Result<Vec<Option<Vec<u8>>>, DomainError>> {
        Box::pin(async move {
            let mut results = Vec::with_capacity(keys.len());
            for key in keys {
                results.push(self.get(key).await?);
            }
            Ok(results)
        })
    }
}

/// Unified byte key/value store port: the single storage surface
/// cache, rate-limit, session-adjacent, and consumer compositions
/// can all sit on. Unlike [`crate::ports::CacheStore`], a `ttl_ms` of zero means
/// "no expiry" (the `KvConnectionPort` convention); compositions
/// namespace keys by purpose because one namespace is shared.
///
/// # Panics
///
/// Implementations must not panic; callers on request paths do not
/// isolate store panics.
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
pub trait ByteKvStore: Send + Sync {
    /// Fetches `key`, honouring its TTL.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the store fails.
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, DomainError>>;

    /// Stores `value` under `key`; `ttl_ms == 0` persists without expiry.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the store fails.
    fn set<'a>(&'a self, key: &'a str, value: &'a [u8], ttl_ms: u64) -> BoxFuture<'a, Result<(), DomainError>>;

    /// Deletes `key`, returning whether an entry was removed.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the store fails.
    fn delete<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<bool, DomainError>>;

    /// Deletes every key matching `prefix`, returning the count removed.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the store fails.
    fn delete_by_prefix<'a>(&'a self, prefix: &'a str) -> BoxFuture<'a, Result<usize, DomainError>>;

    /// Deletes all entries. The default delegates to
    /// [`Self::delete_by_prefix`] with an empty prefix.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the store fails.
    fn clear(&self) -> BoxFuture<'_, Result<(), DomainError>> {
        Box::pin(async move {
            self.delete_by_prefix("").await?;
            Ok(())
        })
    }
}

