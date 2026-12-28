//! Transactional outbox contract coordinated with [`UnitOfWork`] and [`DistributedLockPort`].

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;

use crate::lock::{Lock, LockFactory};

use orion_contracts::{BoxFuture, DistributedLockPort, DomainError, ErrorKind, UnitOfWork};

use crate::uow::GenericInMemoryUnitOfWork;

/// Lifecycle state of an outbox event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum OutboxStatus {

    /// Persisted and awaiting dispatch.
    Pending,

    /// Claimed by a worker lease and currently being dispatched.
    InFlight,

    /// Successfully published.
    Dispatched,

    /// Exhausted retries and moved to dead-letter queue.
    DeadLetter,
}

/// Outbox message persisted atomically with domain state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxRecord {

    /// Unique event identifier.
    pub id: String,

    /// Aggregate identifier.
    pub aggregate_id: String,

    /// Target topic or channel.
    pub topic: String,

    /// Serialized event payload.
    pub payload: Vec<u8>,

    /// Current dispatch status.
    pub status: OutboxStatus,

    /// Delivery attempt counter.
    pub attempts: u32,

    /// Creation timestamp in milliseconds.
    pub created_ms: u64,
    /// Lease token assigned while the record is in flight.
    pub lease_token: Option<u64>,
    /// Monotonic deadline after which an in-flight lease may be reclaimed.
    pub leased_until_ms: Option<u64>,
}

/// Lease duration granted to an outbox claim in milliseconds.
pub const OUTBOX_LEASE_TTL_MS: u64 = 5_000;

/// Engine-agnostic transactional outbox port.
pub trait OutboxContract: Send + Sync {

    /// Enqueues an outbox record within the active [`UnitOfWork`].
    ///
    /// The in-memory implementation stages records through
    /// [`GenericInMemoryUnitOfWork`] and rejects other unit-of-work types;
    /// durable backends implement this method against their own transaction.
    ///
    /// # Errors
    /// Returns [`DomainError`] if persistence fails or the unit of work is incompatible.
    fn append_in_tx(
        &self,
        uow: &mut dyn UnitOfWork,
        record: OutboxRecord,
    ) -> Result<(), DomainError>;


    /// Claims up to `limit` pending records using a [`DistributedLockPort`] lease.
    fn claim_pending<'a>(
        &'a self,
        lock: &'a dyn DistributedLockPort,
        limit: usize,
        now_ms: u64,
    ) -> BoxFuture<'a, Result<Vec<OutboxRecord>, DomainError>>;


    /// Marks a claimed record as dispatched.
    ///
    /// # Errors
    /// Returns [`DomainError`] if the record does not exist.
    fn mark_dispatched(&self, id: &str, token: u64) -> Result<(), DomainError>;
}

/// Recovery operations exposed independently so trait objects can requeue
/// and reclaim expired leases without downcasting to the in-memory type.
pub trait OutboxRecovery: OutboxContract {
    /// Returns an in-flight record to pending (or dead-letter at `max_attempts`).
    ///
    /// # Errors
    /// Returns [`DomainError`] when the record is missing, not in flight, the token is stale, or locks are poisoned.
    fn requeue_in_flight(&self, id: &str, token: u64, max_attempts: u32) -> Result<OutboxStatus, DomainError>;

    /// Reclaims expired in-flight leases at `now_ms`.
    ///
    /// # Errors
    /// Returns [`DomainError`] if locks are poisoned.
    fn reclaim_expired(&self, now_ms: u64, max_attempts: u32) -> Result<usize, DomainError>;
}

/// In-memory [`OutboxContract`] implementation for deterministic testing.
///
/// The lock primitive is injected through `F`; hosts keep using [`InMemoryOutbox`].
pub struct GenericInMemoryOutbox<F: LockFactory> {
    records: Arc<F::Lock<Vec<OutboxRecord>>>,
    leases: Arc<F::Lock<BTreeMap<String, u64>>>,
    lease_ttl_ms: u64,
    lock_name: String,
}

impl<F: LockFactory> fmt::Debug for GenericInMemoryOutbox<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GenericInMemoryOutbox")
            .finish_non_exhaustive()
    }
}

/// Host alias keeping the [`std`] mutex behind the generic outbox.
#[cfg(feature = "std")]
pub type InMemoryOutbox = GenericInMemoryOutbox<crate::lock::StdFactory>;

impl<F: LockFactory> Default for GenericInMemoryOutbox<F> {
    fn default() -> Self {
        Self {
            records: Arc::new(F::Lock::new(Vec::new())),
            leases: Arc::new(F::Lock::new(BTreeMap::new())),
            lease_ttl_ms: OUTBOX_LEASE_TTL_MS,
            lock_name: String::from("orion:outbox:dispatch"),
        }
    }
}

impl<F: LockFactory> GenericInMemoryOutbox<F> {

    /// Sets the dispatch lease duration in milliseconds.
    #[must_use]
    pub fn with_lease_ttl_ms(mut self, lease_ttl_ms: u64) -> Self {
        self.lease_ttl_ms = lease_ttl_ms;
        self
    }

    /// Sets the distributed lock key used by [`OutboxContract::claim_pending`].
    ///
    /// Give each independent outbox/tenant its own key so deployments do not
    /// serialize unrelated dispatchers behind one global lock.
    #[must_use]
    pub fn with_lock_name(mut self, lock_name: impl Into<String>) -> Self {
        self.lock_name = lock_name.into();
        self
    }

    /// Creates an empty in-memory outbox store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }


    /// Returns a snapshot of stored records.
    ///
    /// # Errors
    /// Returns [`DomainError`] if the internal lock is poisoned.
    pub fn snapshot(&self) -> Result<Vec<OutboxRecord>, DomainError> {
        let guard = self
            .records
            .lock()
            .map_err(|_poison| {
                DomainError::new(
                    ErrorKind::Internal,
                    "ORION_DATA_OUTBOX_LOCK",
                    "outbox lock poisoned",
                )
            })?;
        Ok(guard.clone())
    }


    fn requeue_in_flight_inner(
        &self,
        id: &str,
        token: u64,
        max_attempts: u32,
    ) -> Result<OutboxStatus, DomainError> {
        let mut guard = self.records.lock().map_err(|_poison| {
            DomainError::new(
                ErrorKind::Internal,
                "ORION_DATA_OUTBOX_LOCK",
                "outbox lock poisoned",
            )
        })?;
        let mut lease_guard = self.leases.lock().map_err(|_poison| {
            DomainError::new(
                ErrorKind::Internal,
                "ORION_DATA_OUTBOX_LOCK",
                "outbox lease lock poisoned",
            )
        })?;
        let Some(rec) = guard.iter_mut().find(|r| r.id == id) else {
            return Err(DomainError::new(
                ErrorKind::NotFound,
                "ORION_DATA_OUTBOX_NOT_FOUND",
                "outbox record not found",
            ));
        };
        if rec.status != OutboxStatus::InFlight || lease_guard.get(id) != Some(&token) {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "ORION_DATA_OUTBOX_LEASE",
                "record is not held by the supplied lease",
            ));
        }
        rec.attempts = rec.attempts.saturating_add(1);
        rec.status = if rec.attempts >= max_attempts {
            OutboxStatus::DeadLetter
        } else {
            OutboxStatus::Pending
        };
        rec.lease_token = None;
        rec.leased_until_ms = None;
        lease_guard.remove(id);
        Ok(rec.status)
    }

    /// Reclaims in-flight leases whose deadline has passed.
    ///
    /// # Errors
    /// Returns [`DomainError`] if either internal lock is poisoned.
    fn reclaim_expired_inner(
        &self,
        now_ms: u64,
        max_attempts: u32,
    ) -> Result<usize, DomainError> {
        let mut guard = self.records.lock().map_err(|_poison| {
            DomainError::new(
                ErrorKind::Internal,
                "ORION_DATA_OUTBOX_LOCK",
                "outbox lock poisoned",
            )
        })?;
        let mut lease_guard = self.leases.lock().map_err(|_poison| {
            DomainError::new(
                ErrorKind::Internal,
                "ORION_DATA_OUTBOX_LOCK",
                "outbox lease lock poisoned",
            )
        })?;
        let mut reclaimed = 0;
        for rec in guard.iter_mut() {
            let expired = rec.status == OutboxStatus::InFlight
                && rec
                    .leased_until_ms
                    .is_some_and(|deadline| deadline <= now_ms);
            if !expired {
                continue;
            }
            rec.attempts = rec.attempts.saturating_add(1);
            rec.status = if rec.attempts >= max_attempts {
                OutboxStatus::DeadLetter
            } else {
                OutboxStatus::Pending
            };
            rec.lease_token = None;
            rec.leased_until_ms = None;
            lease_guard.remove(&rec.id);
            reclaimed += 1;
        }
        Ok(reclaimed)
    }
}

impl<F: LockFactory + 'static> OutboxContract for GenericInMemoryOutbox<F>
where
    F::Lock<Vec<OutboxRecord>>: Send + Sync + 'static,
    F::Lock<BTreeMap<String, u64>>: Send + Sync,
{
    fn append_in_tx(
        &self,
        uow: &mut dyn UnitOfWork,
        record: OutboxRecord,
    ) -> Result<(), DomainError> {
        let Some(tx) = uow
            .as_any_mut()
            .downcast_mut::<GenericInMemoryUnitOfWork<F>>() else {
            return Err(DomainError::new(
                ErrorKind::Internal,
                "ORION_DATA_UOW_MISMATCH",
                "outbox requires InMemoryUnitOfWork",
            ));
        };
        let existing = self.records.lock().map_err(|_poison| {
            DomainError::new(
                ErrorKind::Internal,
                "ORION_DATA_OUTBOX_LOCK",
                "outbox lock poisoned",
            )
        })?;
        if existing.iter().any(|stored| stored.id == record.id) {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "ORION_DATA_OUTBOX_DUPLICATE",
                "outbox record id already exists",
            ));
        }
        drop(existing);
        let normalized = OutboxRecord {
            status: OutboxStatus::Pending,
            attempts: 0,
            lease_token: None,
            ..record
        };
        tx.stage_outbox(Arc::clone(&self.records), normalized);
        Ok(())
    }

    fn claim_pending<'a>(
        &'a self,
        lock: &'a dyn DistributedLockPort,
        limit: usize,
        now_ms: u64,
    ) -> BoxFuture<'a, Result<Vec<OutboxRecord>, DomainError>> {
        Box::pin(async move {
            let Some(token) = lock.try_acquire(&self.lock_name, self.lease_ttl_ms).await? else {
                return Ok(Vec::new());
            };
            let claimed = {
                let mut guard = self.records.lock().map_err(|_poison| {
                    DomainError::new(
                        ErrorKind::Internal,
                        "ORION_DATA_OUTBOX_LOCK",
                        "outbox lock poisoned",
                    )
                })?;
                let mut lease_guard = self.leases.lock().map_err(|_poison| {
                    DomainError::new(
                        ErrorKind::Internal,
                        "ORION_DATA_OUTBOX_LOCK",
                        "outbox lease lock poisoned",
                    )
                })?;
                let mut out = Vec::new();
                for rec in guard.iter_mut() {
                    if out.len() >= limit {
                        break;
                    }
                    if rec.status == OutboxStatus::Pending {
                        rec.status = OutboxStatus::InFlight;
                        rec.lease_token = Some(token);
                        rec.leased_until_ms = Some(now_ms.saturating_add(self.lease_ttl_ms));
                        lease_guard.insert(rec.id.clone(), token);
                        out.push(rec.clone());
                    }
                }
                out
            };
            if let Err(error) = lock.release(&self.lock_name, token).await {
                let mut guard = self.records.lock().map_err(|_poison| {
                    DomainError::new(
                        ErrorKind::Internal,
                        "ORION_DATA_OUTBOX_LOCK",
                        "outbox lock poisoned",
                    )
                })?;
                let mut lease_guard = self.leases.lock().map_err(|_poison| {
                    DomainError::new(
                        ErrorKind::Internal,
                        "ORION_DATA_OUTBOX_LOCK",
                        "outbox lease lock poisoned",
                    )
                })?;
                let claimed_ids: Vec<&str> = claimed.iter().map(|rec| rec.id.as_str()).collect();
                for rec in guard.iter_mut() {
                    if claimed_ids.contains(&rec.id.as_str())
                        && rec.status == OutboxStatus::InFlight
                        && rec.lease_token == Some(token)
                    {
                        rec.status = OutboxStatus::Pending;
                        rec.lease_token = None;
                        rec.leased_until_ms = None;
                    }
                }
                for id in claimed_ids {
                    lease_guard.remove(id);
                }
                return Err(error);
            }
            Ok(claimed)
        })
    }

    fn mark_dispatched(&self, id: &str, token: u64) -> Result<(), DomainError> {
        let mut guard = self
            .records
            .lock()
            .map_err(|_poison| {
                DomainError::new(
                    ErrorKind::Internal,
                    "ORION_DATA_OUTBOX_LOCK",
                    "outbox lock poisoned",
                )
            })?;
        let mut lease_guard = self.leases.lock().map_err(|_poison| {
            DomainError::new(
                ErrorKind::Internal,
                "ORION_DATA_OUTBOX_LOCK",
                "outbox lease lock poisoned",
            )
        })?;
        let Some(rec) = guard.iter_mut().find(|r| r.id == id) else {
            return Err(DomainError::new(
                ErrorKind::NotFound,
                "ORION_DATA_OUTBOX_NOT_FOUND",
                "outbox record not found",
            ));
        };
        if rec.status != OutboxStatus::InFlight || lease_guard.get(id) != Some(&token) {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "ORION_DATA_OUTBOX_LEASE",
                "record is not held by the supplied lease",
            ));
        }
        rec.status = OutboxStatus::Dispatched;
        rec.attempts = rec.attempts.saturating_add(1);
        rec.lease_token = None;
        rec.leased_until_ms = None;
        lease_guard.remove(id);
        Ok(())
    }
}


impl<F: LockFactory + 'static> OutboxRecovery for GenericInMemoryOutbox<F>
where
    F::Lock<Vec<OutboxRecord>>: Send + Sync + 'static,
    F::Lock<BTreeMap<String, u64>>: Send + Sync,
{
    fn requeue_in_flight(&self, id: &str, token: u64, max_attempts: u32) -> Result<OutboxStatus, DomainError> {
        Self::requeue_in_flight_inner(self, id, token, max_attempts)
    }

    fn reclaim_expired(&self, now_ms: u64, max_attempts: u32) -> Result<usize, DomainError> {
        Self::reclaim_expired_inner(self, now_ms, max_attempts)
    }
}
