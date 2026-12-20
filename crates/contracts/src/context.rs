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

/// Monotonic millisecond clock port for `stale-drop` deadline evaluation.
///
/// Implemented by the host (`std` wall clock, `embedded` tick counter, or
/// `SyntheticClock` in tests). `deadline_ms == 0` means no deadline.
pub trait MonotonicClockPort {
 /// Returns monotonic time in milliseconds.
    fn now_ms(&self) -> u64;
}

/// Portable 64-bit atomic counter for `arm32`/`riscv32` without 64-bit atomics.
///
/// On targets with `target_has_atomic = "64"` this wraps `AtomicU64`;
/// otherwise (with `feature = "std"`) it falls back to a `Mutex` so
/// `InMemoryCacheStore`, RED metrics, and `BreakerObserver` keep working
/// on 32-bit MCUs. Unavailable on `no_std` targets without 64-bit atomics.
///
/// # Examples
///
/// ```
/// use orion_contracts::PortableAtomicU64;
///
/// let counter = PortableAtomicU64::new(1);
/// assert_eq!(counter.fetch_add(2), 1);
/// assert_eq!(counter.load(), 3);
/// counter.store(0);
/// assert_eq!(counter.load(), 0);
/// ```
#[cfg(any(target_has_atomic = "64", feature = "std"))]
#[derive(Debug)]
pub struct PortableAtomicU64 {
    #[cfg(target_has_atomic = "64")]
    inner: core::sync::atomic::AtomicU64,
    #[cfg(all(not(target_has_atomic = "64"), feature = "std"))]
    #[expect(clippy::mutex_integer, reason = "32-bit target lacks 64-bit atomics")]
    inner: std::sync::Mutex<u64>,
}

#[cfg(any(target_has_atomic = "64", feature = "std"))]
impl PortableAtomicU64 {
 /// Creates a new counter with `initial` value.
    pub const fn new(initial: u64) -> Self {
        #[cfg(target_has_atomic = "64")]
        {
            Self {
                inner: core::sync::atomic::AtomicU64::new(initial),
            }
        }
        #[cfg(not(target_has_atomic = "64"))]
        {
            Self {
                inner: std::sync::Mutex::new(initial),
            }
        }
    }

 /// Loads the current value.
    pub fn load(&self) -> u64 {
        #[cfg(target_has_atomic = "64")]
        {
            self.inner
                .load(core::sync::atomic::Ordering::Relaxed)
        }
        #[cfg(all(not(target_has_atomic = "64"), feature = "std"))]
        {
            self.inner.lock().map(|g| *g).unwrap_or(0)
        }
    }

 /// Stores `value`.
    pub fn store(&self, value: u64) {
        #[cfg(target_has_atomic = "64")]
        {
            self.inner
                .store(value, core::sync::atomic::Ordering::Relaxed);
        }
        #[cfg(all(not(target_has_atomic = "64"), feature = "std"))]
        {
            if let Ok(mut g) = self.inner.lock() {
                *g = value;
            }
        }
    }

 /// Atomically adds `delta`, returning the previous value.
    pub fn fetch_add(&self, delta: u64) -> u64 {
        #[cfg(target_has_atomic = "64")]
        {
            self.inner
                .fetch_add(delta, core::sync::atomic::Ordering::Relaxed)
        }
        #[cfg(all(not(target_has_atomic = "64"), feature = "std"))]
        {
            self.inner
                .lock()
                .map(|mut g| {
                    let prev = *g;
                    *g = prev.saturating_add(delta);
                    prev
                })
                .unwrap_or(0)
        }
    }

    /// Atomically subtracts `delta`, returning the previous value.
    pub fn fetch_sub(&self, delta: u64) -> u64 {
        #[cfg(target_has_atomic = "64")]
        {
            self.inner
                .fetch_sub(delta, core::sync::atomic::Ordering::Relaxed)
        }
        #[cfg(all(not(target_has_atomic = "64"), feature = "std"))]
        {
            self.inner
                .lock()
                .map(|mut g| {
                    let prev = *g;
                    *g = prev.saturating_sub(delta);
                    prev
                })
                .unwrap_or(0)
        }
    }

    /// Atomically sets `new` when the current value equals `current`.
    ///
    /// Returns `true` when the swap happened.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_contracts::PortableAtomicU64;
    ///
    /// let counter = PortableAtomicU64::new(0);
    /// assert!(counter.compare_exchange(0, 1));
    /// assert!(!counter.compare_exchange(0, 2));
    /// assert_eq!(counter.load(), 1);
    /// ```
    pub fn compare_exchange(&self, current: u64, new: u64) -> bool {
        #[cfg(target_has_atomic = "64")]
        {
            self.inner
                .compare_exchange(
                    current,
                    new,
                    core::sync::atomic::Ordering::Relaxed,
                    core::sync::atomic::Ordering::Relaxed,
                )
                .is_ok()
        }
        #[cfg(all(not(target_has_atomic = "64"), feature = "std"))]
        {
            self.inner
                .lock()
                .map(|mut guard| {
                    if *guard == current {
                        *guard = new;
                        true
                    } else {
                        false
                    }
                })
                .unwrap_or(false)
        }
    }
}

/// Cooperative cancellation signal safe to share across async tasks.
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
#[derive(Debug, Clone)]
pub struct CancellationToken {
    cancelled: Arc<AtomicBool>,
    parent: Option<Arc<Self>>,
}

#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
impl CancellationToken {
 /// Creates a new uncancelled token.
    pub fn new() -> Self {
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
            parent: None,
        }
    }

 /// Creates an isolated child token that observes cancellation from `self`
 /// without propagating child cancellations back up to the parent or siblings.
    #[must_use]
    pub fn child(&self) -> Self {
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
            parent: Some(Arc::new(self.clone())),
        }
    }

 /// Triggers cancellation for all clones of this token.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

 /// Returns `true` when both tokens share the same underlying signal.
    #[must_use]
    pub fn same_token(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.cancelled, &other.cancelled)
    }

 /// Returns `true` if cancellation has been requested on this token or an ancestor.
    pub fn is_cancelled(&self) -> bool {
        let mut current = Some(self);
        while let Some(token) = current {
            if token.cancelled.load(Ordering::Acquire) {
                return true;
            }
            current = token.parent.as_deref();
        }
        false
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
#[derive(Clone)]
pub struct CallContext {
    tenant: TenantScope,
    correlation_id: CorrelationId,
    cancellation: CancellationToken,
    consistency: ReadConsistency,
    role: ProjectionRole,
    authenticated_subject: Option<alloc::sync::Arc<str>>,
    authenticated_roles: Option<alloc::sync::Arc<[alloc::string::String]>>,
    principal: Option<alloc::sync::Arc<crate::principal::AuthPrincipal>>,
    peer_credentials: Option<crate::protocol::PeerCredentials>,
    locals: Option<alloc::sync::Arc<alloc::collections::BTreeMap<alloc::string::String, alloc::string::String>>>,
    typed_extensions: Option<alloc::sync::Arc<alloc::collections::BTreeMap<core::any::TypeId, alloc::sync::Arc<dyn core::any::Any + Send + Sync>>>>,
    deadline_at_ms: Option<u64>,
    extension_state: Option<alloc::sync::Arc<dyn core::any::Any + Send + Sync>>,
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
            authenticated_subject: None,
            authenticated_roles: None,
            principal: None,
            peer_credentials: None,
            locals: None,
            typed_extensions: None,
            deadline_at_ms: None,
            extension_state: None,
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

    /// Returns the authenticated subject attached by the pipeline, if any.
    #[must_use]
    pub fn authenticated_subject(&self) -> Option<&str> {
        self.authenticated_subject.as_deref()
    }

    /// Attaches the authenticated subject to this context.
    ///
    /// The pipeline calls this after authentication succeeds so
    /// handlers and interceptors read the identity from the same
    /// immutable context they already receive.
    #[must_use]
    pub fn with_authenticated_subject(mut self, subject: impl Into<alloc::string::String>) -> Self {
        self.authenticated_subject = Some(alloc::sync::Arc::from(subject.into()));
        self
    }

    /// Replaces the tenant isolation scope for this call context.
    #[must_use]
    pub const fn with_tenant(mut self, tenant: TenantScope) -> Self {
        self.tenant = tenant;
        self
    }

    /// Replaces the effective egress projection role for this call context.
    #[must_use]
    pub const fn with_role(mut self, role: ProjectionRole) -> Self {
        self.role = role;
        self
    }

    /// Returns the authenticated authorization roles attached by the pipeline.
    #[must_use]
    pub fn authenticated_roles(&self) -> &[alloc::string::String] {
        self.authenticated_roles.as_deref().unwrap_or(&[])
    }

    /// Attaches authorization roles resolved during authentication.
    #[must_use]
    pub fn with_authenticated_roles(
        mut self,
        roles: impl Into<alloc::vec::Vec<alloc::string::String>>,
    ) -> Self {
        let items: alloc::vec::Vec<alloc::string::String> = roles.into();
        self.authenticated_roles = if items.is_empty() {
            None
        } else {
            Some(alloc::sync::Arc::from(items))
        };
        self
    }

    /// Returns the typed authenticated principal attached by the pipeline, if any.
    #[must_use]
    pub fn principal(&self) -> Option<&crate::principal::AuthPrincipal> {
        self.principal.as_deref()
    }

    /// Attaches a typed [`crate::principal::AuthPrincipal`] to this context.
    #[must_use]
    pub fn with_principal(mut self, principal: crate::principal::AuthPrincipal) -> Self {
        self.authenticated_subject = Some(alloc::sync::Arc::from(principal.subject()));
        self.authenticated_roles = if principal.roles().is_empty() {
            None
        } else {
            Some(alloc::sync::Arc::from(principal.roles().to_vec()))
        };
        self.principal = Some(alloc::sync::Arc::new(principal));
        self
    }

    /// Returns verified Unix domain socket peer credentials when present.
    #[must_use]
    pub const fn peer_credentials(&self) -> Option<crate::protocol::PeerCredentials> {
        self.peer_credentials
    }

    /// Replaces the cancellation token carried by this context. Cancelling
    /// a clone of the installed token signals only this context.
    #[must_use]
    pub fn with_cancellation(mut self, token: CancellationToken) -> Self {
        self.cancellation = token;
        self
    }

    /// Attaches verified transport peer credentials to this context.
    #[must_use]
    pub const fn with_peer_credentials(mut self, creds: crate::protocol::PeerCredentials) -> Self {
        self.peer_credentials = Some(creds);
        self
    }
}

#[cfg(all(test, feature = "alloc", target_has_atomic = "ptr"))]
mod tests {
    use super::CancellationToken;

    #[test]
    fn child_token_propagates_parent_cancellation_without_aliasing_siblings() {
        let parent = CancellationToken::new();
        let child_a = parent.child();
        let child_b = parent.child();
        assert!(!child_a.same_token(&child_b));
        assert!(!parent.same_token(&child_a));
        assert!(!child_a.is_cancelled());

        child_a.cancel();
        assert!(child_a.is_cancelled());
        assert!(!parent.is_cancelled());
        assert!(!child_b.is_cancelled());

        parent.cancel();
        assert!(parent.is_cancelled());
        assert!(child_b.is_cancelled());
    }
}

#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
#[path = "context_locals.rs"]
mod locals_impl;
