//! Priority-laned `JobQueue` with `SsrfPolicy`, deduplication, reaper, TTL eviction, and HMAC callbacks.

use std::collections::{BTreeMap, VecDeque};

use orion_contracts::{
    CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind, OperationCall,
    OutboundHttpPort, ProjectionRole, ReadConsistency, TenantScope,
};
use orion_crypto::hmac_sha256;
use orion_resilience::{TripPhase, CallOutcome, TripGate};
use orion_security::SsrfPolicy;

use crate::job_events::JobEventBroker;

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
#[derive(Debug)]
pub struct JobQueue {
    jobs: BTreeMap<String, JobRecord>,
    vip: VecDeque<String>,
    standard: VecDeque<String>,
    dlq: VecDeque<String>,
    events: VecDeque<JobStatusEvent>,
    pub(crate) broker: JobEventBroker,
    ssrf: SsrfPolicy,
    vip_cap: usize,
    standard_cap: usize,
    vip_in_flight: usize,
    standard_in_flight: usize,
    max_dlq: usize,
    max_events: usize,
    breakers: BTreeMap<String, TripGate>,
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
        let queue = match lane {
            JobLane::Vip => &mut self.vip,
            JobLane::Standard => &mut self.standard,
        };
        while let Some(id) = queue.pop_front() {
            if let Some(rec) = self.jobs.get_mut(&id)
                && rec.status == JobStatus::Pending
            {
                rec.status = JobStatus::Processing;
                rec.updated_at_ms = now_ms;
                let snapshot = rec.clone();
                self.emit_event(&id, JobStatus::Processing, "leased");
                return Some(snapshot);
            }
        }
        None
    }

 /// Marks an in-flight job completed and releases its lane slot.
    pub fn complete(&mut self, id: &str, now_ms: u64) {
        let mut released_lane = None;
        if let Some(rec) = self.jobs.get_mut(id) {
            if rec.status == JobStatus::Processing {
                released_lane = Some(rec.lane);
            }
            rec.status = JobStatus::Completed;
            rec.updated_at_ms = now_ms;
        }
        if let Some(lane) = released_lane {
            self.release_slot(lane);
            self.emit_event(id, JobStatus::Completed, "completed");
        } else if self.jobs.contains_key(id) {
            self.emit_event(id, JobStatus::Completed, "completed");
        }
    }

 /// Transitions an async-accepted job (`202`) to [`JobStatus::Failed`] after async validation fails.
    pub fn fail_validation(&mut self, id: &str, reason: &str, now_ms: u64) {
        let mut released_lane = None;
        if let Some(rec) = self.jobs.get_mut(id) {
            if rec.status == JobStatus::Processing {
                released_lane = Some(rec.lane);
            }
            rec.status = JobStatus::Failed;
            rec.updated_at_ms = now_ms;
        }
        if let Some(lane) = released_lane {
            self.release_slot(lane);
        }
        if self.jobs.contains_key(id) {
            self.emit_event(id, JobStatus::Failed, reason);
        }
    }

 /// Moves a job to the bounded dead-letter queue.
    pub fn move_to_dlq(&mut self, id: &str, now_ms: u64) {
        let mut released_lane = None;
        if let Some(rec) = self.jobs.get_mut(id) {
            if rec.status == JobStatus::Processing {
                released_lane = Some(rec.lane);
            }
            rec.status = JobStatus::DeadLettered;
            rec.updated_at_ms = now_ms;
        }
        if let Some(lane) = released_lane {
            self.release_slot(lane);
        }
        if self.jobs.contains_key(id) {
            if self.dlq.len() >= self.max_dlq {
                let _ = self.dlq.pop_front();
            }
            self.dlq.push_back(id.to_string());
            self.emit_event(id, JobStatus::DeadLettered, "dead-lettered");
        }
    }

 /// Reaps stuck `Processing` jobs whose lease exceeded `lease_ms`, re-queuing up to `max_attempts`.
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
            let mut action = None;
            if let Some(rec) = self.jobs.get_mut(&id) {
                let lane = rec.lane;
                rec.attempts = rec.attempts.saturating_add(1);
                rec.updated_at_ms = now_ms;
                let exhausted = rec.attempts >= max_attempts;
                if !exhausted {
                    rec.status = JobStatus::Pending;
                }
                action = Some((lane, exhausted));
            }
            if let Some((lane, exhausted)) = action {
                if exhausted {
                    self.move_to_dlq(&id, now_ms);
                } else {
                    self.release_slot(lane);
                    match lane {
                        JobLane::Vip => self.vip.push_back(id.clone()),
                        JobLane::Standard => self.standard.push_back(id.clone()),
                    }
                    self.emit_event(&id, JobStatus::Pending, "reaped");
                }
                reaped += 1;
            }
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
        Ok(())
    }

 /// Delivers an HMAC-SHA256 signed webhook callback via [`OutboundHttpPort`] with per-target breaker.
 ///
 /// Retries `5xx`/`429` up to `max_retries` and stops immediately on `4xx`.
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] if SSRF policy, circuit breaker, or HTTP delivery fails.
    pub async fn dispatch_callback(
        &mut self,
        id: &str,
        hmac_secret: &[u8],
        payload: &[u8],
        http: &dyn OutboundHttpPort,
        now_ms: u64,
        max_retries: u32,
    ) -> Result<Vec<u8>, DomainError> {
        let Some(url) = self.jobs.get(id).and_then(|r| r.callback_url.clone()) else {
            return Err(DomainError::new(
                ErrorKind::NotFound,
                "JOB_NO_CALLBACK",
                "job has no callback url",
            ));
        };
        self.ssrf.validate_url(&url).map_err(DomainError::from)?;
        let target_key = url.split('/').nth(2).unwrap_or("unknown").to_string();
        let breaker = self
            .breakers
            .entry(target_key)
            .or_insert_with(|| TripGate::new(3, 30_000));
        breaker.allow(now_ms, None).map_err(DomainError::from)?;

        let sig = hmac_sha256(hmac_secret, payload);
        let mut sig_hex = String::with_capacity(64);
        for byte in sig {
            let _ = core::fmt::Write::write_fmt(&mut sig_hex, format_args!("{byte:02x}"));
        }
        let header_val = format!("sha256={sig_hex}");
        let ctx = CallContext::new(
            TenantScope::Global,
            CorrelationId::default(),
            CancellationToken::new(),
            ReadConsistency::Primary,
            ProjectionRole::default(),
        );
        let mut attempt = 0_u32;
        loop {
            let mut metadata = BTreeMap::new();
            metadata.insert(String::from("x-orion-signature"), header_val.clone());
            let call = OperationCall {
                operation: url.clone(),
                payload: payload.to_vec(),
                metadata,
            };
            match http.send(&ctx, call).await {
                Ok(out) if out.status == 429 || out.status >= 500 => {
                    breaker.record_outcome(CallOutcome::ServerFailure, now_ms, None);
                    if attempt >= max_retries || breaker.state() == TripPhase::Open {
                        return Err(DomainError::new(
                            ErrorKind::Unavailable,
                            "JOB_CALLBACK_UNAVAILABLE",
                            "callback unavailable",
                        ));
                    }
                    attempt += 1;
                }
                Ok(out) if out.status >= 400 => {
                    breaker.record_outcome(CallOutcome::ClientError, now_ms, None);
                    return Err(DomainError::new(
                        ErrorKind::InvalidInput,
                        "JOB_CALLBACK_REJECTED",
                        "callback rejected",
                    ));
                }
                Ok(out) => {
                    breaker.record_outcome(CallOutcome::Success, now_ms, None);
                    return Ok(out.payload);
                }
                Err(err) if err.kind() == ErrorKind::InvalidInput || err.kind() == ErrorKind::Forbidden => {
                    breaker.record_outcome(CallOutcome::ClientError, now_ms, None);
                    return Err(err);
                }
                Err(err) => {
                    breaker.record_outcome(CallOutcome::ServerFailure, now_ms, None);
                    if attempt >= max_retries || breaker.state() == TripPhase::Open {
                        return Err(err);
                    }
                    attempt += 1;
                }
            }
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.jobs.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.jobs.is_empty()
    }

 /// Returns a snapshot of a job by `id`.
    pub fn get(&self, id: &str) -> Option<&JobRecord> {
        self.jobs.get(id)
    }

 /// Returns the dead-lettered job IDs.
    pub fn dlq(&self) -> &VecDeque<String> {
        &self.dlq
    }

 /// Drains pending status events for SSE multi-subscriber broadcast.
    pub fn drain_events(&mut self) -> Vec<JobStatusEvent> {
        self.events.drain(..).collect()
    }

    fn release_slot(&mut self, lane: JobLane) {
        match lane {
            JobLane::Vip => self.vip_in_flight = self.vip_in_flight.saturating_sub(1),
            JobLane::Standard => {
                self.standard_in_flight = self.standard_in_flight.saturating_sub(1);
            }
        }
    }

    fn emit_event(&mut self, job_id: &str, status: JobStatus, detail: &str) {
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
