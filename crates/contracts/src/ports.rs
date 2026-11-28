//! Transversal async and sync ports for runtime, data, cache, and operations.

#[cfg(feature = "alloc")]
use alloc::boxed::Box;
#[cfg(feature = "alloc")]
use core::future::Future;
#[cfg(feature = "alloc")]
use core::pin::Pin;

#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
use alloc::collections::BTreeMap;
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
use alloc::string::String;
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
use alloc::vec::Vec;

#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
use crate::context::CallContext;
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
use crate::error::DomainError;

/// Heap-allocated `Send` future alias for object-safe async ports.
#[cfg(feature = "alloc")]
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Invocation request passed to [`OperationInvoker`].
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationCall {
    /// Target operation identifier (e.g. `"orders.create"`).
    pub operation: String,
    /// Serialized request payload bytes.
    pub payload: Vec<u8>,
    /// Transport-neutral metadata headers.
    pub metadata: BTreeMap<String, String>,
}

/// Invocation response returned by [`OperationInvoker`].
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationOutput {
    /// Canonical status code.
    pub status: u16,
    /// Serialized response payload bytes.
    pub payload: Vec<u8>,
    /// Transport-neutral response metadata.
    pub metadata: BTreeMap<String, String>,
}

/// Transport-agnostic operation invocation port.
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
pub trait OperationInvoker: Send + Sync {
    /// Executes an operation within the provided immutable [`CallContext`].
    fn invoke<'a>(
        &'a self,
        ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>>;
}

/// Transaction unit-of-work port supporting safe downcast without `unsafe`.
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
pub trait UnitOfWork: Send + Sync {
    /// Commits the active transaction.
    fn commit(self: Box<Self>) -> BoxFuture<'static, Result<(), DomainError>>;

    /// Explicitly rolls back the active transaction.
    fn rollback(self: Box<Self>) -> BoxFuture<'static, Result<(), DomainError>>;

    /// Exposes the underlying engine transaction via `Any` without `unsafe`.
    fn as_any_mut(&mut self) -> &mut dyn core::any::Any;
}

/// Translates external storage or driver error codes into [`DomainError`].
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
pub trait ErrorTranslator: Send + Sync {
    /// Maps an external engine error code into a sanitized [`DomainError`].
    fn translate_code(&self, external_code: &str) -> DomainError;
}

/// Pool saturation state reported by [`HealthProbe`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PoolHealthState {
    /// Pool has ample spare capacity.
    Healthy,
    /// Pool is experiencing elevated utilization.
    Degraded,
    /// Pool is saturated and rejecting or queuing work.
    Saturated,
}

/// Snapshot of a resource pool's health and utilization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PoolHealth {
    /// Pool health classification.
    pub state: PoolHealthState,
    /// Utilization percentage (`0..=100`).
    pub utilization_pct: u8,
}

/// Health check port implemented by external pools, stores, and adapters.
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
pub trait HealthProbe: Send + Sync {
    /// Returns the current [`PoolHealth`] snapshot.
    fn health(&self) -> BoxFuture<'_, Result<PoolHealth, DomainError>>;
}

/// Cache store port with prefix invalidation support.
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
pub trait CacheStore: Send + Sync {
    /// Fetches a cached byte payload by key.
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, DomainError>>;

    /// Stores a byte payload with a TTL in milliseconds.
    fn set<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
        ttl_ms: u64,
    ) -> BoxFuture<'a, Result<(), DomainError>>;

    /// Deletes all keys matching `prefix` and returns the count removed.
    fn remove_by_prefix<'a>(
        &'a self,
        prefix: &'a str,
    ) -> BoxFuture<'a, Result<u64, DomainError>>;
}

/// Distributed lock port for leader election and scheduled job coordination.
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
pub trait DistributedLockPort: Send + Sync {
    /// Attempts to acquire a named lock for `ttl_ms` milliseconds, returning a fencing token.
    fn try_acquire<'a>(
        &'a self,
        lock_name: &'a str,
        ttl_ms: u64,
    ) -> BoxFuture<'a, Result<Option<u64>, DomainError>>;

    /// Releases a previously acquired lock using its fencing token.
    fn release<'a>(
        &'a self,
        lock_name: &'a str,
        fencing_token: u64,
    ) -> BoxFuture<'a, Result<(), DomainError>>;
}
