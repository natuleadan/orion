//! Durable job-record store port and its in-memory reference adapter.
//!
//! The queue mirrors every record transition into the attached
//! [`JobStorePort`] so a consumer adapter (backed by a database pool
//! or a KV connection in consumer code) is the durable truth across
//! restarts, while the in-memory queue stays the working set. See
//! [`JobQueue::restore_from_store`](crate::JobQueue::restore_from_store).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use orion_contracts::DomainError;

use crate::jobs::{JobLane, JobQueue, JobRecord, JobStatus};

/// Durable store for job records, supplied by the consumer.
///
/// Contract for implementations:
/// - `put` is atomic per record (fully stored or not stored) and
///   must return a typed error instead of guessing.
/// - `put`/`get`/`remove` are called while the caller holds the
///   queue lock (for example the `SharedJobQueue` mutex): they must
///   be bounded-blocking and must never call back into the queue.
/// - Exactly one active queue instance may attach to a store: `put`
///   is blind replace with no compare-and-swap claim, so two live
///   queues sharing one store could lease the same id twice.
/// - `remove` is idempotent by outcome (`Ok(false)` when absent).
///
/// # Examples
///
/// ```
/// use orion_runtime::{
///     InMemoryJobStore, JobLane, JobRecord, JobStatus, JobStorePort,
/// };
///
/// let store = InMemoryJobStore::new();
/// let record = JobRecord {
///     id: String::from("j1"),
///     lane: JobLane::Standard,
///     status: JobStatus::Pending,
///     callback_url: None,
///     updated_at_ms: 10,
///     attempts: 0,
/// };
/// store.put(&record).expect("stores");
/// assert_eq!(store.get("j1").expect("readable").expect("present").status, JobStatus::Pending);
/// assert!(store.remove("j1").expect("removes"));
/// assert!(store.get("j1").expect("readable").is_none());
/// ```
pub trait JobStorePort: Send + Sync {
    /// Stores `record`, replacing any previous version with the same id.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the record could not be stored;
    /// callers must treat the transition as not durable.
    fn put(&self, record: &JobRecord) -> Result<(), DomainError>;

    /// Returns the stored record for `id`, if any.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the record could not be read.
    fn get(&self, id: &str) -> Result<Option<JobRecord>, DomainError>;

    /// Removes the record for `id`; returns whether one was stored.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the removal could not be done.
    fn remove(&self, id: &str) -> Result<bool, DomainError>;

    /// Lists every stored job id, sorted.
    fn ids(&self) -> Vec<String>;
}

/// In-memory [`JobStorePort`] reference adapter (tests, single-process
/// durability handover, and consumer doubles).
#[derive(Debug, Default)]
pub struct InMemoryJobStore {
    records: Mutex<BTreeMap<String, JobRecord>>,
}

impl InMemoryJobStore {
    /// Creates an empty store.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_runtime::InMemoryJobStore;
    ///
    /// let store = InMemoryJobStore::new();
    /// assert!(format!("{store:?}").contains("InMemoryJobStore"));
    /// ```
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of stored records.
    #[must_use]
    pub fn len(&self) -> usize {
        // Poison recovery is deliberate: this signature cannot
        // return an error (fallible operations return STORE_LOCK).
        match self.records.lock() {
            Ok(guard) => guard.len(),
            Err(poisoned) => poisoned.into_inner().len(),
        }
    }

    /// Returns whether the store holds no records.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn store_lock_error() -> DomainError {
    use orion_contracts::ErrorKind;
    DomainError::new(ErrorKind::Internal, "STORE_LOCK", "job store lock poisoned")
}

impl JobStorePort for InMemoryJobStore {
    fn put(&self, record: &JobRecord) -> Result<(), DomainError> {
        let mut guard = self.records.lock().map_err(|_poisoned| store_lock_error())?;
        guard.insert(record.id.clone(), record.clone());
        Ok(())
    }

    fn get(&self, id: &str) -> Result<Option<JobRecord>, DomainError> {
        let guard = self.records.lock().map_err(|_poisoned| store_lock_error())?;
        Ok(guard.get(id).cloned())
    }

    fn remove(&self, id: &str) -> Result<bool, DomainError> {
        let mut guard = self.records.lock().map_err(|_poisoned| store_lock_error())?;
        Ok(guard.remove(id).is_some())
    }

    fn ids(&self) -> Vec<String> {
        // Poison recovery is deliberate: listing cannot return an
        // error here (fallible operations return STORE_LOCK).
        let guard = match self.records.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.keys().cloned().collect()
    }
}

impl JobQueue {
 /// Attaches a durable [`JobStorePort`] mirrored on every transition.
 ///
 /// From this point the store is the durable truth: enqueues and
 /// leases that the store rejects fail closed, and terminal
 /// transitions revert to their previous record (counted in
 /// [`Self::persist_failures`]) when the store rejects the mirror.
 /// Records already in the queue are not backfilled; call
 /// [`Self::restore_from_store`] on a fresh queue backed by a
 /// pre-populated store instead.
 ///
 /// # Examples
 ///
 /// ```
 /// use std::sync::Arc;
 ///
 /// use orion_runtime::{InMemoryJobStore, JobQueue};
 ///
 /// let queue = JobQueue::default().with_store(Arc::new(InMemoryJobStore::new()));
 /// assert_eq!(queue.persist_failures(), 0);
 /// ```
 #[must_use]
 pub fn with_store(mut self, store: Arc<dyn JobStorePort>) -> Self {
     self.store = Some(store);
     self
 }

 /// Number of mirror writes the attached store has rejected.
 /// Enqueue and lease rejections also revert; terminal-transition
 /// and removal rejections revert their record or leave the store
 /// row in place (see [`Self::restore_from_store`]) and are counted
 /// here because those signatures cannot return an error.
 #[must_use]
 pub fn persist_failures(&self) -> usize {
     self.persist_failures
 }

 pub(crate) fn persist(&mut self, id: &str) -> Result<(), DomainError> {
     let Some(store) = &self.store else {
         return Ok(());
     };
     let Some(record) = self.jobs.get(id).cloned() else {
         return Ok(());
     };
     store.put(&record)
 }

 pub(crate) fn persist_counted_result(&mut self, id: &str) -> Result<(), DomainError> {
     match self.persist(id) {
         Ok(()) => Ok(()),
         Err(err) => {
             self.persist_failures = self.persist_failures.saturating_add(1);
             Err(err)
         }
     }
 }

 pub(crate) fn store_remove_counted(&mut self, id: &str) {
     if let Some(store) = &self.store
         && store.remove(id).is_err()
     {
         self.persist_failures = self.persist_failures.saturating_add(1);
     }
 }

 /// Restores a snapshot taken before a failed mirror write.
 pub(crate) fn revert_record(&mut self, previous: JobRecord) {
     self.jobs.insert(previous.id.clone(), previous);
 }

 /// Drops `id` from DLQ membership (delete, eviction, re-enqueue).
 pub(crate) fn remove_from_dlq(&mut self, id: &str) {
     self.dlq.retain(|candidate| candidate != id);
 }

    /// Restores records from the attached store (boot recovery).
    ///
    /// `Processing` records return to `Pending` — an unconfirmed
    /// claim becomes reclaimable exactly once — terminal records
    /// are kept for polling, and dead-lettered ids rejoin the DLQ.
    /// Intended on a fresh queue before any lease; records whose id
    /// is already present are skipped. Restored records are not
    /// re-persisted and emit no events. Lane order after restore is
    /// lexicographic by id, not enqueue time.
    ///
    /// # Errors
    ///
    /// Returns the store error when a listed record cannot be read
    /// (errors propagate). A record that vanishes between listing
    /// and reading is skipped under the single-writer boot contract.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::sync::Arc;
    ///
    /// use orion_runtime::{InMemoryJobStore, JobQueue, JobStorePort};
    ///
    /// let store: Arc<dyn JobStorePort> = Arc::new(InMemoryJobStore::new());
    /// let mut queue = JobQueue::default().with_store(Arc::clone(&store));
    /// queue.enqueue("j1", orion_runtime::JobLane::Standard, None, 10).expect("enqueues");
    /// let mut restored = JobQueue::default().with_store(store);
    /// assert_eq!(restored.restore_from_store().expect("restores"), 1);
    /// assert!(restored.get("j1").is_some());
    /// ```
    pub fn restore_from_store(&mut self) -> Result<usize, DomainError> {
        let Some(store) = self.store.clone() else {
            return Ok(0);
        };
        let mut records = Vec::new();
        for id in store.ids() {
            if let Some(record) = store.get(&id)? {
                records.push(record);
            }
        }
        Ok(self.restore_records(records))
    }

    /// Restores `records` into this queue; see [`Self::restore_from_store`].
    pub fn restore_records(&mut self, mut records: Vec<JobRecord>) -> usize {
        records.sort_by(|left, right| left.id.cmp(&right.id));
        records.dedup_by(|left, right| left.id == right.id);
        let mut restored = 0_usize;
        for mut record in records {
            if self.jobs.contains_key(&record.id) {
                continue;
            }
            if record.status == JobStatus::Processing {
                record.status = JobStatus::Pending;
            }
            let lane = record.lane;
            let id = record.id.clone();
            let status = record.status;
            self.jobs.insert(id.clone(), record);
            match status {
                JobStatus::Pending => match lane {
                    JobLane::Vip => self.vip.push_back(id),
                    JobLane::Standard => self.standard.push_back(id),
                },
                JobStatus::DeadLettered => {
                    if self.dlq.len() >= self.max_dlq {
                        let _ = self.dlq.pop_front();
                    }
                    self.dlq.push_back(id);
                }
                JobStatus::Processing | JobStatus::Completed | JobStatus::Failed => {}
            }
            restored += 1;
        }
        restored
    }

 /// Marks an in-flight job completed and releases its lane slot.
    ///
    /// With a store attached the transition is durable before the
    /// slot is released or the event emitted; a rejected mirror
    /// reverts the record (the job stays `Processing`) and counts
    /// in `persist_failures`. External worker effects remain
    /// at-least-once: consumers key effects by job id.
    pub fn complete(&mut self, id: &str, now_ms: u64) {
        let previous = self.jobs.get(id).cloned();
        let Some(previous) = previous else {
            return;
        };
        let was_processing = previous.status == JobStatus::Processing;
        let was_dead_lettered = previous.status == JobStatus::DeadLettered;
        let lane = previous.lane;
        if let Some(rec) = self.jobs.get_mut(id) {
            rec.status = JobStatus::Completed;
            rec.updated_at_ms = now_ms;
        }
        if self.persist_counted_result(id).is_err() {
            self.revert_record(previous);
            return;
        }
        if was_processing {
            self.release_slot(lane);
        }
        if was_dead_lettered {
            self.remove_from_dlq(id);
        }
        self.emit_event(id, JobStatus::Completed, "completed");
    }

 /// Transitions an async-accepted job (`202`) to [`JobStatus::Failed`] after async validation fails.
 /// A rejected store mirror reverts to the previous record (see `complete`).
    pub fn fail_validation(&mut self, id: &str, reason: &str, now_ms: u64) {
        let previous = self.jobs.get(id).cloned();
        let Some(previous) = previous else {
            return;
        };
        let was_processing = previous.status == JobStatus::Processing;
        let was_dead_lettered = previous.status == JobStatus::DeadLettered;
        let lane = previous.lane;
        if let Some(rec) = self.jobs.get_mut(id) {
            rec.status = JobStatus::Failed;
            rec.updated_at_ms = now_ms;
        }
        if self.persist_counted_result(id).is_err() {
            self.revert_record(previous);
            return;
        }
        if was_processing {
            self.release_slot(lane);
        }
        if was_dead_lettered {
            self.remove_from_dlq(id);
        }
        self.emit_event(id, JobStatus::Failed, reason);
    }

 /// Moves a job to the bounded dead-letter queue.
 /// A rejected store mirror reverts to the previous record (see `complete`).
    pub fn move_to_dlq(&mut self, id: &str, now_ms: u64) {
        let previous = self.jobs.get(id).cloned();
        let Some(previous) = previous else {
            return;
        };
        let was_processing = previous.status == JobStatus::Processing;
        let lane = previous.lane;
        if let Some(rec) = self.jobs.get_mut(id) {
            rec.status = JobStatus::DeadLettered;
            rec.updated_at_ms = now_ms;
        }
        if self.persist_counted_result(id).is_err() {
            self.revert_record(previous);
            return;
        }
        if was_processing {
            self.release_slot(lane);
        }
        if !self.dlq.iter().any(|candidate| candidate == id)
            && self.dlq.len() >= self.max_dlq
        {
            let _ = self.dlq.pop_front();
        }
        if !self.dlq.iter().any(|candidate| candidate == id) {
            self.dlq.push_back(id.to_string());
        }
        self.emit_event(id, JobStatus::DeadLettered, "dead-lettered");
    }

}
