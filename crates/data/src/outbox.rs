//! Transactional outbox contract coordinated with [`UnitOfWork`] and [`DistributedLockPort`].

use std::sync::{Arc, Mutex};

use orion_contracts::{BoxFuture, DistributedLockPort, DomainError, ErrorKind, UnitOfWork};

/// Lifecycle state of an outbox event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum OutboxStatus {
    /// Persisted and awaiting dispatch.
    Pending,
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
}

/// Engine-agnostic transactional outbox port.
pub trait OutboxContract: Send + Sync {
    /// Enqueues an outbox record within the active [`UnitOfWork`].
    ///
    /// # Errors
    /// Returns [`DomainError`] if persistence fails.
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
    ) -> BoxFuture<'a, Result<Vec<OutboxRecord>, DomainError>>;

    /// Marks a claimed record as dispatched.
    ///
    /// # Errors
    /// Returns [`DomainError`] if the record does not exist.
    fn mark_dispatched(&self, id: &str) -> Result<(), DomainError>;
}

/// In-memory [`OutboxContract`] implementation for deterministic testing.
#[derive(Debug, Default)]
pub struct InMemoryOutbox {
    records: Arc<Mutex<Vec<OutboxRecord>>>,
}

impl InMemoryOutbox {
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
}

impl OutboxContract for InMemoryOutbox {
    fn append_in_tx(
        &self,
        uow: &mut dyn UnitOfWork,
        record: OutboxRecord,
    ) -> Result<(), DomainError> {
        let _tx = uow.as_any_mut();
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
        guard.push(record);
        Ok(())
    }

    fn claim_pending<'a>(
        &'a self,
        lock: &'a dyn DistributedLockPort,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<OutboxRecord>, DomainError>> {
        Box::pin(async move {
            let Some(token) = lock.try_acquire("orion:outbox:dispatch", 5_000).await? else {
                return Ok(Vec::new());
            };
            let claimed = {
                let guard = self.records.lock().map_err(|_poison| {
                    DomainError::new(
                        ErrorKind::Internal,
                        "ORION_DATA_OUTBOX_LOCK",
                        "outbox lock poisoned",
                    )
                })?;
                guard
                    .iter()
                    .filter(|r| r.status == OutboxStatus::Pending)
                    .take(limit)
                    .cloned()
                    .collect()
            };
            lock.release("orion:outbox:dispatch", token).await?;
            Ok(claimed)
        })
    }

    fn mark_dispatched(&self, id: &str) -> Result<(), DomainError> {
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
        let Some(rec) = guard.iter_mut().find(|r| r.id == id) else {
            return Err(DomainError::new(
                ErrorKind::NotFound,
                "ORION_DATA_OUTBOX_NOT_FOUND",
                "outbox record not found",
            ));
        };
        rec.status = OutboxStatus::Dispatched;
        rec.attempts = rec.attempts.saturating_add(1);
        Ok(())
    }
}
