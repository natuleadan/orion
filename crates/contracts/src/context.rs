//! Execution context, tenancy, clocks, entropy, and cancellation contracts.

use crate::types::{Timestamp, Uuid};

#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
use alloc::sync::Arc;
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
use core::sync::atomic::{AtomicBool, Ordering};

/// Tenant isolation scope carried in [`CallContext`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum TenantScope {
    /// System-wide / non-tenant operation.
    #[default]
    Global,
    /// Scoped to a specific tenant UUID.
    Tenant(Uuid),
}

/// Request/trace correlation identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct CorrelationId(Uuid);

impl CorrelationId {
    /// Creates a [`CorrelationId`] from a [`Uuid`].
    pub const fn new(id: Uuid) -> Self {
        Self(id)
    }

    /// Returns the underlying [`Uuid`].
    pub const fn get(self) -> Uuid {
        self.0
    }
}

/// Read consistency preference for data queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum ReadConsistency {
    /// Route reads to the primary writer for read-your-writes consistency.
    #[default]
    Primary,
    /// Allow routing reads to a read replica.
    Replica,
}

/// Caller projection role used for field-level exposure and redaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[non_exhaustive]
pub enum ProjectionRole {
    /// Unauthenticated or public caller.
    #[default]
    Public,
    /// Authenticated end-user.
    Authenticated,
    /// Privileged operator.
    Operator,
    /// Full system administrator.
    Admin,
}

/// Portable clock port for `no_std` and `std` environments.
pub trait Clock {
    /// Returns the current timestamp.
    fn now(&self) -> Timestamp;

    /// Returns the current monotonic or wall-clock time in milliseconds.
    fn now_millis(&self) -> i64 {
        self.now().to_unix_millis().unwrap_or(0)
    }
}

/// Portable entropy source port for generating IDs and nonces without `std`.
pub trait EntropySource {
    /// Fills `dest` with random bytes.
    fn fill_bytes(&mut self, dest: &mut [u8]);
}

/// Cooperative cancellation signal safe to share across async tasks.
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
#[derive(Debug, Clone)]
pub struct CancellationToken {
    cancelled: Arc<AtomicBool>,
}

#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
impl CancellationToken {
    /// Creates a new uncancelled token.
    pub fn new() -> Self {
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Triggers cancellation for all clones of this token.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    /// Returns `true` if cancellation has been requested.
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
}

#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
impl Default for CancellationToken {
    fn default() -> Self {
        Self::new()
    }
}

/// Immutable per-request execution context.
///
/// Never holds a consumable `UnitOfWork` or relies on thread-local state.
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
#[derive(Debug, Clone)]
pub struct CallContext {
    tenant: TenantScope,
    correlation_id: CorrelationId,
    cancellation: CancellationToken,
    consistency: ReadConsistency,
    role: ProjectionRole,
}

#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
impl CallContext {
    /// Creates a new immutable [`CallContext`].
    pub const fn new(
        tenant: TenantScope,
        correlation_id: CorrelationId,
        cancellation: CancellationToken,
        consistency: ReadConsistency,
        role: ProjectionRole,
    ) -> Self {
        Self {
            tenant,
            correlation_id,
            cancellation,
            consistency,
            role,
        }
    }

    /// Returns the tenant isolation scope.
    pub const fn tenant(&self) -> TenantScope {
        self.tenant
    }

    /// Returns the correlation identifier.
    pub const fn correlation_id(&self) -> CorrelationId {
        self.correlation_id
    }

    /// Returns a reference to the cancellation token.
    pub const fn cancellation(&self) -> &CancellationToken {
        &self.cancellation
    }

    /// Returns the requested read consistency.
    pub const fn consistency(&self) -> ReadConsistency {
        self.consistency
    }

    /// Returns the active projection role.
    pub const fn role(&self) -> ProjectionRole {
        self.role
    }
}
