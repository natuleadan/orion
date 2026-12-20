//! Priority-laned `JobQueue` with `SsrfPolicy`, deduplication, reaper, TTL eviction, and HMAC callbacks.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use orion_contracts::{DomainError, ErrorKind};
use orion_resilience::TripGate;
use orion_security::SsrfPolicy;

use crate::job_events::JobEventBroker;
use crate::job_store::JobStorePort;

pub use crate::job_shared::SharedJobQueue;

/// Lifecycle state of a queued background job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum JobStatus {
 /// Queued and awaiting a worker.
    Pending,
 /// Currently leased to a worker.
    Processing,
 /// Finished successfully.
    Completed,
 /// Failed async validation (`202 -> Failed`).
    Failed,
 /// Exhausted retries and moved to the dead-letter queue.
    DeadLettered,
}

/// Priority lane for queued jobs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum JobLane {
 /// High-priority lane.
    Vip,
 /// Standard-priority lane.
    Standard,
}

/// Stored metadata for a background job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobRecord {
 /// Unique job identifier.
    pub id: String,
 /// Assigned priority lane.
    pub lane: JobLane,
 /// Current lifecycle status.
    pub status: JobStatus,
 /// Optional validated callback URL.
    pub callback_url: Option<String>,
 /// Enqueue or last-transition timestamp in milliseconds.
    pub updated_at_ms: u64,
 /// Number of delivery attempts performed.
    pub attempts: u32,
}

/// Status transition event emitted to SSE / multi-subscriber observers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobStatusEvent {
 /// Job identifier.
    pub job_id: String,
 /// New status.
    pub status: JobStatus,
 /// Optional diagnostic detail.
    pub detail: String,
}

/// Priority-laned job queue with SSRF-validated callbacks, concurrency caps, reaper, and DLQ.
pub struct JobQueue {
    pub(crate) jobs: BTreeMap<String, JobRecord>,
    pub(crate) vip: VecDeque<String>,
    pub(crate) standard: VecDeque<String>,
    pub(crate) dlq: VecDeque<String>,
    pub(crate) events: VecDeque<JobStatusEvent>,
    pub(crate) broker: JobEventBroker,
    pub(crate) ssrf: SsrfPolicy,
    pub(crate) vip_cap: usize,
    pub(crate) standard_cap: usize,
    pub(crate) vip_in_flight: usize,
    pub(crate) standard_in_flight: usize,
    pub(crate) max_dlq: usize,
    pub(crate) max_events: usize,
    pub(crate) breakers: BTreeMap<String, TripGate>,
    pub(crate) observer: orion_resilience::TransitionCounter,
    pub(crate) store: Option<Arc<dyn JobStorePort>>,
    pub(crate) persist_failures: usize,
    pub(crate) callback_delay: Arc<dyn crate::jobs_callback::CallbackDelay>,
    pub(crate) callback_predicate: Option<orion_resilience::RetryPredicateFn>,
}


impl std::fmt::Debug for JobQueue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JobQueue")
            .field("jobs", &self.jobs)
            .field("vip", &self.vip)
            .field("standard", &self.standard)
            .field("dlq", &self.dlq)
            .field("events", &self.events)
            .field("broker", &self.broker)
            .field("ssrf", &self.ssrf)
            .field("vip_cap", &self.vip_cap)
            .field("standard_cap", &self.standard_cap)
            .field("vip_in_flight", &self.vip_in_flight)
            .field("standard_in_flight", &self.standard_in_flight)
            .field("max_dlq", &self.max_dlq)
            .field("max_events", &self.max_events)
            .field("breakers", &self.breakers)
            .field("observer", &self.observer)
            .field("has_store", &self.store.is_some())
            .field("persist_failures", &self.persist_failures)
            .field("callback_delay", &"<sink>")
            .field("callback_predicate_present", &self.callback_predicate.is_some())
            .finish()
    }
}

impl Default for JobQueue {
    fn default() -> Self {
        Self::new(SsrfPolicy::default(), 8, 8)
    }
}

impl JobQueue {
 /// Creates a [`JobQueue`] with explicit [`SsrfPolicy`] and per-lane concurrency caps.
    pub fn new(ssrf: SsrfPolicy, vip_cap: usize, standard_cap: usize) -> Self {
        Self {
            jobs: BTreeMap::new(),
            vip: VecDeque::new(),
            standard: VecDeque::new(),
            dlq: VecDeque::new(),
            events: VecDeque::new(),
            broker: JobEventBroker::new(),
            ssrf,
            vip_cap: vip_cap.max(1),
            standard_cap: standard_cap.max(1),
            vip_in_flight: 0,
            standard_in_flight: 0,
            max_dlq: 1_024,
            max_events: 1_024,
            breakers: BTreeMap::new(),
            observer: orion_resilience::TransitionCounter::new(),
            store: None,
            persist_failures: 0,
            callback_delay: Arc::new(crate::jobs_callback::ThreadCallbackDelay),
            callback_predicate: None,
        }
    }

 /// Enqueues a job with deduplication on `Pending`, `409` on `Processing`, and `SsrfPolicy` callback check.
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] (`Conflict` if `Processing`, or `SsrfBlocked`/validation error).
    pub fn enqueue(
        &mut self,
        id: impl Into<String>,
        lane: JobLane,
        callback_url: Option<String>,
        now_ms: u64,
    ) -> Result<(), DomainError> {
        let id_str = id.into();
        if let Some(url) = &callback_url {
            self.ssrf.validate_url(url).map_err(DomainError::from)?;
        }
        if let Some(existing) = self.jobs.get(&id_str) {
            match existing.status {
                JobStatus::Processing => {
                    return Err(DomainError::new(
                        ErrorKind::Conflict,
                        "JOB_ALREADY_PROCESSING",
                        "job is already processing",
                    ));
                }
                JobStatus::Pending => {
 // Deduplicate: keep existing pending queue entry intact.
                    return Ok(());
                }
                JobStatus::Completed | JobStatus::Failed | JobStatus::DeadLettered => {}
            }
        }
        let previous = self.jobs.get(&id_str).cloned();
        self.jobs.insert(
            id_str.clone(),
            JobRecord {
                id: id_str.clone(),
                lane,
                status: JobStatus::Pending,
                callback_url,
                updated_at_ms: now_ms,
                attempts: 0,
            },
        );
        if let Err(err) = self.persist(&id_str) {
            match previous {
                Some(previous_record) => {
                    self.jobs.insert(id_str.clone(), previous_record);
                }
                None => {
                    self.jobs.remove(&id_str);
                }
            }
            self.persist_failures = self.persist_failures.saturating_add(1);
            return Err(err);
        }
        if previous.is_some() {
            self.remove_from_dlq(&id_str);
        }
        match lane {
            JobLane::Vip => self.vip.push_back(id_str.clone()),
            JobLane::Standard => self.standard.push_back(id_str.clone()),
        }
        self.emit_event(&id_str, JobStatus::Pending, "enqueued");
        Ok(())
    }

 /// Pops the next eligible job respecting per-lane concurrency caps (`Vip` first, without starving `Standard`).
    pub fn pop_next(&mut self, now_ms: u64) -> Option<JobRecord> {
        if self.vip_in_flight < self.vip_cap
            && let Some(rec) = self.pop_from_lane(JobLane::Vip, now_ms)
        {
            self.vip_in_flight += 1;
            return Some(rec);
        }
        if self.standard_in_flight < self.standard_cap
            && let Some(rec) = self.pop_from_lane(JobLane::Standard, now_ms)
        {
            self.standard_in_flight += 1;
            return Some(rec);
        }
        None
    }

    fn pop_from_lane(&mut self, lane: JobLane, now_ms: u64) -> Option<JobRecord> {
        loop {
            let next_id = match lane {
                JobLane::Vip => self.vip.pop_front(),
                JobLane::Standard => self.standard.pop_front(),
            };
            let id = next_id?;
            let leased = match self.jobs.get_mut(&id) {
                Some(rec) if rec.status == JobStatus::Pending => {
                    let previous_updated_at_ms = rec.updated_at_ms;
                    rec.status = JobStatus::Processing;
                    rec.updated_at_ms = now_ms;
                    Some((rec.clone(), previous_updated_at_ms))
                }
                _ => None,
            };
            let Some((snapshot, previous_updated_at_ms)) = leased else {
                continue;
            };
            if self.persist(&id).is_err() {
                // Fail closed: unconfirmed lease reverts to Pending.
                self.persist_failures = self.persist_failures.saturating_add(1);
                if let Some(rec) = self.jobs.get_mut(&id) {
                    rec.status = JobStatus::Pending;
                    rec.updated_at_ms = previous_updated_at_ms;
                }
                match lane {
                    JobLane::Vip => self.vip.push_front(id),
                    JobLane::Standard => self.standard.push_front(id),
                }
                return None;
            }
            self.emit_event(&id, JobStatus::Processing, "leased");
            return Some(snapshot);
        }
    }

 /// Reaps stuck `Processing` jobs whose lease exceeded `lease_ms`, re-queuing up to `max_attempts`.
 ///
 /// With a store attached each reclaim is durable before the slot
 /// is released and the event emitted; a rejected mirror reverts
 /// the record to its previous `Processing` state, counts in
 /// `persist_failures`, and is not included in the returned count.
    pub fn reap_stuck(&mut self, now_ms: u64, lease_ms: u64, max_attempts: u32) -> usize {
        let stuck_ids: Vec<String> = self
            .jobs
            .iter()
            .filter_map(|(id, rec)| {
                if rec.status == JobStatus::Processing
                    && now_ms.saturating_sub(rec.updated_at_ms) >= lease_ms
                {
                    Some(id.clone())
                } else {
                    None
                }
            })
            .collect();
        let mut reaped = 0_usize;
        for id in stuck_ids {
            let previous = self.jobs.get(&id).cloned();
            let Some(previous) = previous else {
                continue;
            };
            let lane = previous.lane;
            let attempts = previous.attempts.saturating_add(1);
            let exhausted = attempts >= max_attempts;
            if exhausted {
                // move_to_dlq re-snapshots (with incremented
                // attempts) and reverts on mirror failure.
                if let Some(rec) = self.jobs.get_mut(&id) {
                    rec.attempts = attempts;
                }
                self.move_to_dlq(&id, now_ms);
                if self.jobs.get(&id).is_some_and(|rec| rec.status == JobStatus::DeadLettered) {
                    reaped += 1;
                }
                continue;
            }
            if let Some(rec) = self.jobs.get_mut(&id) {
                rec.attempts = attempts;
                rec.updated_at_ms = now_ms;
                rec.status = JobStatus::Pending;
            }
            if self.persist_counted_result(&id).is_err() {
                self.revert_record(previous);
                continue;
            }
            self.release_slot(lane);
            match lane {
                JobLane::Vip => self.vip.push_back(id.clone()),
                JobLane::Standard => self.standard.push_back(id.clone()),
            }
            self.emit_event(&id, JobStatus::Pending, "reaped");
            reaped += 1;
        }
        reaped
    }

 /// Evicts expired terminal jobs (`Completed`/`Failed`/`DeadLettered`) while preserving active jobs.
    pub fn evict_expired(&mut self, now_ms: u64, ttl_ms: u64) -> usize {
        let expired: Vec<String> = self
            .jobs
            .iter()
            .filter_map(|(id, rec)| {
                let is_terminal = matches!(
                    rec.status,
                    JobStatus::Completed | JobStatus::Failed | JobStatus::DeadLettered
                );
                if is_terminal && now_ms.saturating_sub(rec.updated_at_ms) >= ttl_ms {
                    Some(id.clone())
                } else {
                    None
                }
            })
            .collect();
        let count = expired.len();
        for id in expired {
            self.jobs.remove(&id);
            self.remove_from_dlq(&id);
            self.store_remove_counted(&id);
        }
        count
    }

 /// Deletes a job (`204` -> `Ok()`, `409` if `Processing`, `404` if missing).
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] (`NotFound` or `Conflict`).
    pub fn delete(&mut self, id: &str) -> Result<(), DomainError> {
        let Some(rec) = self.jobs.get(id) else {
            return Err(DomainError::new(
                ErrorKind::NotFound,
                "JOB_NOT_FOUND",
                "job does not exist",
            ));
        };
        if rec.status == JobStatus::Processing {
            return Err(DomainError::new(
                ErrorKind::Conflict,
                "JOB_ALREADY_PROCESSING",
                "cannot delete job while processing",
            ));
        }
        self.jobs.remove(id);
        self.remove_from_dlq(id);
        self.store_remove_counted(id);
        Ok(())
    }

    /// Drains pending status events for SSE multi-subscriber broadcast.
    pub fn drain_events(&mut self) -> Vec<JobStatusEvent> {
        self.events.drain(..).collect()
    }

    pub(crate) fn release_slot(&mut self, lane: JobLane) {
        match lane {
            JobLane::Vip => self.vip_in_flight = self.vip_in_flight.saturating_sub(1),
            JobLane::Standard => {
                self.standard_in_flight = self.standard_in_flight.saturating_sub(1);
            }
        }
    }

    pub(crate) fn emit_event(&mut self, job_id: &str, status: JobStatus, detail: &str) {
        let event = JobStatusEvent {
            job_id: job_id.to_string(),
            status,
            detail: detail.to_string(),
        };
        if self.events.len() >= self.max_events {
            let _ = self.events.pop_front();
        }
        self.events.push_back(event.clone());
        self.broker.publish(&event);
    }
}

impl JobQueue {
    pub(crate) fn len(&self) -> usize {
        self.jobs.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.jobs.is_empty()
    }

    /// Returns breaker transition observations.
    #[must_use]
    pub fn observer(&self) -> &orion_resilience::TransitionCounter {
        &self.observer
    }

    /// Returns a snapshot of a job by `id`.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&JobRecord> {
        self.jobs.get(id)
    }

 /// Returns the dead-lettered job IDs.
    pub fn dlq(&self) -> &VecDeque<String> {
        &self.dlq
    }
}
