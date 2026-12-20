//! Distributed idempotency store port and its completion record.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use crate::error::DomainError;
use super::BoxFuture;

/// Completed idempotency record stored through [`IdempotencyStore::complete`].
///
/// The caller owns hygiene: sensitive credential headers must be stripped
/// and oversized payloads dropped before `complete` is called.
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredIdempotencyReplay {
    /// SHA-256 fingerprint of the original request.
    pub fingerprint: [u8; 32],
    /// Original response status code.
    pub status: u16,
    /// Original response payload bytes.
    pub payload: Vec<u8>,
    /// Original response metadata (sensitive headers already stripped).
    pub metadata: BTreeMap<String, String>,
}

/// Distributed idempotency store port.
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
pub trait IdempotencyStore: Send + Sync {
 /// Attempts to claim an idempotency lease key for `ttl_ms`.
    fn try_claim<'a>(
        &'a self,
        key: &'a str,
        ttl_ms: u64,
    ) -> BoxFuture<'a, Result<bool, DomainError>>;

 /// Returns the completed record for `key`, if one is stored and unexpired.
 ///
 /// The default implementation reports `IDEMPOTENCY_STORE_UNSUPPORTED`;
 /// callers must degrade gracefully (for example to a local cache).
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] when the store fails or does not support reads.
    fn get<'a>(
        &'a self,
        _key: &'a str,
    ) -> BoxFuture<'a, Result<Option<StoredIdempotencyReplay>, DomainError>> {
        Box::pin(async move {
            Err(DomainError::new(
                crate::error::ErrorKind::Unavailable,
                "IDEMPOTENCY_STORE_UNSUPPORTED",
                "idempotency store does not support reads",
            ))
        })
    }

 /// Stores the completed `replay` for `key` for `ttl_ms`.
 ///
 /// The default implementation reports `IDEMPOTENCY_STORE_UNSUPPORTED`;
 /// callers must not fail a successful operation because of it.
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] when the store fails or does not support writes.
    fn complete<'a>(
        &'a self,
        _key: &'a str,
        _replay: StoredIdempotencyReplay,
        _ttl_ms: u64,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move {
            Err(DomainError::new(
                crate::error::ErrorKind::Unavailable,
                "IDEMPOTENCY_STORE_UNSUPPORTED",
                "idempotency store does not support completion records",
            ))
        })
    }

 /// Releases an in-flight claim for `key` without storing a record.
 ///
 /// The default implementation reports `IDEMPOTENCY_STORE_UNSUPPORTED`.
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] when the store fails or does not support releases.
    fn release<'a>(&'a self, _key: &'a str) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move {
            Err(DomainError::new(
                crate::error::ErrorKind::Unavailable,
                "IDEMPOTENCY_STORE_UNSUPPORTED",
                "idempotency store does not support claim release",
            ))
        })
    }
}
