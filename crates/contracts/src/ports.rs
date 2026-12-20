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

 /// Returns the canonical trailing-slash target for `(method, target)` when
 /// this invoker declares an opt-in redirect for it, or `None` otherwise.
 fn trailing_slash_target(&self, _method: &str, _target: &str) -> Option<String> {
    None
 }

 /// Returns whether any route matches `(method, target)`;
 /// invokers without route knowledge report `true` so
 /// unmatched-route skipping stays inert for them.
 fn route_matches(&self, _method: &str, _target: &str) -> bool {
    true
 }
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

#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
#[path = "ports_stream.rs"]
pub mod stream;

#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
pub use stream::{
    BoundedChunkSink, ResponseChunkSink, StreamedOperationHead, StreamingOperationInvoker,
};

#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
#[path = "ports_cancel.rs"]
pub mod cancel;

#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
pub use cancel::{revert_on_cancel, CancelGuard, CancelSafeUnitOfWork};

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

/// Verdict of one liveness or readiness check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HealthVerdict {
    /// The component is healthy.
    Ok,
    /// The component is usable but impaired.
    Degraded,
    /// The component must not receive traffic or be restarted.
    Unhealthy,
}

/// Health check port implemented by external pools, stores, and adapters.
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
pub trait HealthProbe: Send + Sync {
 /// Returns the current [`PoolHealth`] snapshot.
    fn health(&self) -> BoxFuture<'_, Result<PoolHealth, DomainError>>;

 /// Returns the liveness verdict; the default is always [`HealthVerdict::Ok`].
 fn liveness_verdict(&self) -> BoxFuture<'_, Result<HealthVerdict, DomainError>> {
        Box::pin(async { Ok(HealthVerdict::Ok) })
    }

 /// Returns the readiness verdict, derived from [`Self::health`] by default.
 fn readiness_verdict(&self) -> BoxFuture<'_, Result<HealthVerdict, DomainError>> {
        Box::pin(async move {
            self.health().await.map(|pool| match pool.state {
                PoolHealthState::Healthy => HealthVerdict::Ok,
                PoolHealthState::Degraded => HealthVerdict::Degraded,
                _ => HealthVerdict::Unhealthy,
            })
        })
    }
}

/// Consumer-supplied sink for structured log lines.
///
/// Implementations receive one fully formatted, already-redacted
/// line per call. Emission is best-effort: implementations must
/// never panic, because the composition root calls them from the
/// request path after the response has been written.
pub trait LogSink: Send + Sync {
    /// Consumes one formatted log line.
    ///
    /// Callers invoke this synchronously on the request path after
    /// the response is written, while admission guards may still be
    /// held, so implementations should be cheap and non-blocking.
    ///
    /// # Panics
    ///
    /// Implementations must not panic; a panic unwinds the
    /// connection task after the response has been written.
    fn emit(&self, line: &str);

    /// Flushes buffered lines, if the sink buffers.
    ///
    /// The default implementation does nothing; buffered sinks
    /// override it. Composition roots call it at shutdown.
    fn flush(&self) {}

    /// Closes the sink, releasing its resources.
    ///
    /// The default implementation does nothing; sinks holding
    /// handles override it. After close, `emit` behavior is the
    /// implementation's documented contract.
    fn close(&self) {}
}

/// Cache store port with prefix invalidation support.
///
/// # Panics
///
/// Implementations must not panic; callers on request paths do not
/// isolate store panics.
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
pub trait CacheStore: Send + Sync {
 /// Fetches a cached byte payload by key.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the fetch fails.
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, DomainError>>;

 /// Stores a byte payload with a TTL in milliseconds.
 ///
 /// A `ttl_ms` of zero expires the entry immediately (it can never
 /// be read back); this is the established `CacheStore` semantics
 /// and differs from `KvConnectionPort`, where zero persists.
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] when the store fails.
    fn set<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
        ttl_ms: u64,
    ) -> BoxFuture<'a, Result<(), DomainError>>;

 /// Deletes all keys matching `prefix` and returns the count removed.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the deletion fails.
    fn remove_by_prefix<'a>(
        &'a self,
        prefix: &'a str,
    ) -> BoxFuture<'a, Result<u64, DomainError>>;

 /// Fetches many keys in one call, preserving request order.
 ///
 /// The default implementation issues one `get` per key; stores
 /// backed by a pipelining connection override it. The batch fails
 /// as a whole: no partial vector is returned on error, so callers
 /// bound batch sizes to their tolerance for re-fetching.
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] when any underlying fetch fails.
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

/// Core `no_std` zero-alloc record encoder port.
pub trait RecordEncode {
 /// Encodes `self` into `dst`, returning the number of bytes written.
 ///
 /// # Errors
 /// Returns [`crate::error::DomainError`] if `dst` is too small or encoding fails.
    fn encode_record(&self, dst: &mut [u8]) -> Result<usize, crate::error::DomainError>;
}

/// Core `no_std` zero-alloc record decoder port.
pub trait RecordDecode: Sized {
 /// Decodes `Self` from `src`.
 ///
 /// # Errors
 /// Returns [`crate::error::DomainError`] if `src` is malformed.
    fn decode_record(src: &[u8]) -> Result<Self, crate::error::DomainError>;
}

/// Generic `no_std` byte encoder port.
pub trait Encoder<T> {
 /// Encodes `value` into `dst`, returning bytes written.
 ///
 /// # Errors
 /// Returns [`crate::error::DomainError`] on buffer overflow or invalid input.
    fn encode(&self, value: &T, dst: &mut [u8]) -> Result<usize, crate::error::DomainError>;
}

/// Generic `no_std` byte decoder port.
pub trait Decoder<T> {
 /// Decodes `T` from `src`.
 ///
 /// # Errors
 /// Returns [`crate::error::DomainError`] on malformed input.
    fn decode(&self, src: &[u8]) -> Result<T, crate::error::DomainError>;
}

/// Synchronous GAT runner port for `no_std` / embedded execution without heap futures.
pub trait SyncRunner<Req> {
 /// Output type tied to borrow lifetime.
    type Output<'a>
    where
        Self: 'a,
        Req: 'a;

 /// Executes `req` synchronously.
 ///
 /// # Errors
 /// Returns [`crate::error::DomainError`] on failure.
    fn run<'a>(&'a self, req: &'a Req) -> Result<Self::Output<'a>, crate::error::DomainError>;
}

/// Async timer port for non-blocking delays.
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
pub trait AsyncTimerPort: Send + Sync {
 /// Sleeps for `duration_ms` milliseconds.
    fn sleep_ms(&self, duration_ms: u64) -> BoxFuture<'_, ()>;
}

/// Task spawner port for structured background work.
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
pub trait TaskSpawnerPort: Send + Sync {
 /// Spawns a future task onto the executor.
 ///
 /// # Errors
 /// Returns [`DomainError`] if the executor rejects the task.
    fn spawn(&self, task: BoxFuture<'static, ()>) -> Result<(), DomainError>;
}

/// Outbound HTTP client port.
///
/// Metadata protocol: a `method` entry (any casing) declares the
/// verb for typed clients; absent means `GET`. Unknown verbs are
/// rejected before transport. Other metadata entries become wire
/// headers except reserved keys owned by the transport.
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
pub trait OutboundHttpPort: Send + Sync {
 /// Sends an HTTP call and returns the response status and body.
    fn send<'a>(
        &'a self,
        ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>>;
}

/// Outbound WebSocket client port.
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
pub trait OutboundWssPort: Send + Sync {
 /// Sends a WebSocket frame payload to `endpoint`.
    fn send_frame<'a>(
        &'a self,
        ctx: &'a CallContext,
        endpoint: &'a str,
        payload: &'a [u8],
    ) -> BoxFuture<'a, Result<(), DomainError>>;
}

/// Outbound Server-Sent Events client port.
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
pub trait OutboundSsePort: Send + Sync {
 /// Subscribes to an SSE endpoint starting from optional `last_event_id`.
    fn subscribe<'a>(
        &'a self,
        ctx: &'a CallContext,
        endpoint: &'a str,
        last_event_id: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Vec<u8>, DomainError>>;
}

/// Outbound gRPC client port.
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
pub trait OutboundGrpcPort: Send + Sync {
 /// Invokes a unary gRPC method.
    fn invoke_unary<'a>(
        &'a self,
        ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>>;
}

/// Static asset storage port.
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
pub trait AssetStore: Send + Sync {
 /// Fetches an asset payload by sanitized key.
    fn get_asset<'a>(
        &'a self,
        key: &'a str,
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>, DomainError>>;
}

/// Distributed rate-limit counter store port.
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
pub trait RateLimitStore: Send + Sync {
 /// Increments `key` within `window_ms` and returns the updated count.
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] when the store fails.
 ///
 /// # Panics
 ///
 /// Implementations must not panic on request paths.
    fn increment<'a>(
        &'a self,
        key: &'a str,
        window_ms: u64,
    ) -> BoxFuture<'a, Result<u64, DomainError>>;
}

#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
#[path = "ports_idempotency.rs"]
mod idempotency_port;
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
pub use idempotency_port::{IdempotencyStore, StoredIdempotencyReplay};

#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
#[path = "ports_queue.rs"]
mod queue;
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
pub use queue::{DistributedQueuePort, EmailMessage, EmailPort, QueueMessage};

/// Background job queue port.
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
pub trait JobQueuePort: Send + Sync {
 /// Enqueues a serialized job payload onto `queue`.
 ///
 /// # Errors
 /// Returns [`DomainError`] if the queue rejects the payload.
    fn enqueue<'a>(
        &'a self,
        queue: &'a str,
        payload: &'a [u8],
    ) -> BoxFuture<'a, Result<(), DomainError>>;
}

