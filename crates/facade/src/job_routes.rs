//! Async job entry surface: the `202` + polling / delete / SSE contract.
//!
//! [`JobRoutes`] is the composition helper over a
//! [`SharedJobQueue`]: it registers
//! four typed operations — `jobs.submit` (202 Accepted), `jobs.get`
//! (polling), `jobs.delete` (204), and `jobs.events` (SSE text) —
//! and answers them from the queue (and its attached durable
//! store, when the consumer attached one). Status truth is one:
//! polling, SSE events, and the store observe the same record
//! transitions, persisted before any event is emitted.
//!
//! Job ids are restricted to `[A-Za-z0-9._-]` (at most 128 chars)
//! at this boundary, and JSON rendering escapes everything else.
//! Ids produced through direct `JobQueue` use bypass that boundary,
//! so the SSE sink additionally sanitizes the `id:` field (invalid
//! characters become `_`) — frame injection is impossible either
//! way. Attach durability by constructing the shared
//! queue over a store-backed queue:
//! `SharedJobQueue(Arc::new(Mutex::new(JobQueue::default().with_store(store))))`.

use std::fmt::Write as _;

use orion_contracts::{
    BoxFuture, CallContext, DomainError, ErrorKind, OperationCall, OperationInvoker,
    OperationOutput,
};
use orion_runtime::{JobLane, JobRecord, JobStatus, SharedJobQueue};

/// Composition helper for the asynchronous job entry contract.
///
/// Not `Clone`: clones would share one drain cursor. Dropping the
/// helper unsubscribes its event observer on a best-effort basis.
#[derive(Debug)]
pub struct JobRoutes {
    shared: SharedJobQueue,
    subscriber: usize,
}

impl Drop for JobRoutes {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.shared.0.lock() {
            let _ = guard.unsubscribe(self.subscriber);
        }
    }
}

impl JobRoutes {
    /// Creates the helper and subscribes to job status events now,
    /// so no transition after composition is missed by `jobs.events`
    /// (modulo the broker's bounded per-subscriber retention, which
    /// evicts oldest events past its cap without a gap marker).
    ///
    /// The events stream is global and unfiltered by default: every
    /// job's transitions reach it, so callers must be authorized
    /// upstream before `jobs.events` is exposed.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_runtime::SharedJobQueue;
    /// use orion_facade::JobRoutes;
    ///
    /// let routes = JobRoutes::new(SharedJobQueue::default());
    /// assert!(format!("{routes:?}").contains("JobRoutes"));
    /// ```
    #[must_use]
    pub fn new(shared: SharedJobQueue) -> Self {
        let subscriber = {
            // Poison recovery is deliberate here: construction cannot
            // return an error, and every later use fails JOB_LOCK.
            let mut guard = match shared.0.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard.subscribe()
        };
        Self { shared, subscriber }
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, orion_runtime::JobQueue>, DomainError> {
        self.shared.0.lock().map_err(|_poisoned| {
            DomainError::new(ErrorKind::Internal, "JOB_LOCK", "job queue lock poisoned")
        })
    }

    /// Submits a job: `202` with the pending record as JSON.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] for invalid ids (`JOB_ID_INVALID`),
    /// SSRF-blocked callbacks, store rejections, an
    /// already-processing id, or a poisoned queue lock (`JOB_LOCK`).
    pub fn submit(
        &self,
        id: &str,
        lane: JobLane,
        callback_url: Option<String>,
        now_ms: u64,
    ) -> Result<OperationOutput, DomainError> {
        validate_job_id(id)?;
        let record = {
            let mut guard = self.lock()?;
            guard.enqueue(id, lane, callback_url, now_ms)?;
            guard.get(id).cloned()
        }
        .ok_or_else(|| {
            DomainError::new(ErrorKind::NotFound, "JOB_NOT_FOUND", "job does not exist")
        })?;
        Ok(json_output(202, &render_record(&record)))
    }

    /// Polls one job: `200` with its record as JSON.
    ///
    /// # Errors
    ///
    /// Returns `JOB_NOT_FOUND` when the id is unknown,
    /// `JOB_ID_INVALID` for malformed ids, or `JOB_LOCK` when the
    /// queue lock is poisoned.
    pub fn poll(&self, id: &str) -> Result<OperationOutput, DomainError> {
        validate_job_id(id)?;
        let record = self.lock()?.get(id).cloned().ok_or_else(|| {
            DomainError::new(ErrorKind::NotFound, "JOB_NOT_FOUND", "job does not exist")
        })?;
        Ok(json_output(200, &render_record(&record)))
    }

    /// Deletes one job: `204` with an empty payload.
    ///
    /// Idempotent in effect: a deleted job is gone for polling,
    /// the store, and later deletes report it missing.
    ///
    /// # Errors
    ///
    /// Returns `JOB_NOT_FOUND` for unknown ids,
    /// `JOB_ALREADY_PROCESSING` while the job is leased,
    /// `JOB_ID_INVALID` for malformed ids, or `JOB_LOCK` when the
    /// queue lock is poisoned.
    pub fn delete_job(&self, id: &str) -> Result<OperationOutput, DomainError> {
        validate_job_id(id)?;
        self.lock()?.delete(id)?;
        Ok(OperationOutput { status: 204, payload: Vec::new(), metadata: fresh_metadata() })
    }

    /// Drains this helper's subscriber as SSE text frames.
    ///
    /// The stream is global: frames for every job, including
    /// free-text failure details. Authorize callers upstream.
    ///
    /// # Errors
    ///
    /// Returns `JOB_LOCK` only when the queue lock is poisoned.
    pub fn events_text(&self) -> Result<OperationOutput, DomainError> {
        self.events_filtered(None)
    }

    /// Drains this helper's subscriber, keeping only `job_id` frames.
    ///
    /// Draining consumes the other jobs' queued events for this
    /// subscriber; use only when the filtered view is the contract.
    ///
    /// # Errors
    ///
    /// Returns `JOB_ID_INVALID` for malformed ids or `JOB_LOCK`
    /// when the queue lock is poisoned.
    pub fn events_text_for(&self, job_id: &str) -> Result<OperationOutput, DomainError> {
        validate_job_id(job_id)?;
        self.events_filtered(Some(job_id))
    }

    fn events_filtered(&self, only_job: Option<&str>) -> Result<OperationOutput, DomainError> {
        let events = self.lock()?.drain_subscriber(self.subscriber);
        let mut text = String::new();
        for event in &events {
            if only_job.is_some_and(|job| job != event.job_id) {
                continue;
            }
            let _ = write!(
                text,
                "id: {}\nevent: {}\ndata: {{\"job_id\":\"{}\",\"status\":\"{}\",\"detail\":\"{}\"}}\n\n",
                sanitize_sse_id(&event.job_id),
                status_name(event.status),
                json_escape(&event.job_id),
                status_name(event.status),
                json_escape(&event.detail),
            );
        }
        Ok(OperationOutput {
            status: 200,
            payload: text.into_bytes(),
            metadata: fresh_metadata(),
        })
    }
}

impl OperationInvoker for JobRoutes {
    fn invoke<'a>(
        &'a self,
        _ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            match call.operation.as_str() {
                "jobs.submit" => {
                    let id = payload_id(&call)?;
                    let lane = match call.metadata.get("lane").map(String::as_str) {
                        None | Some("standard") => JobLane::Standard,
                        Some("vip") => JobLane::Vip,
                        Some(_) => {
                            return Err(DomainError::new(
                                ErrorKind::InvalidInput,
                                "JOB_LANE_INVALID",
                                "unknown job lane",
                            ));
                        }
                    };
                    let callback = call.metadata.get("callback_url").cloned();
                    let now_ms = match call.metadata.get("now_ms") {
                        None => now_ms_system(),
                        Some(raw) => raw.parse::<u64>().map_err(|_parse| {
                            DomainError::new(
                                ErrorKind::InvalidInput,
                                "JOB_NOW_INVALID",
                                "now_ms is not a u64",
                            )
                        })?,
                    };
                    self.submit(&id, lane, callback, now_ms)
                }
                "jobs.get" => self.poll(&payload_id(&call)?),
                "jobs.delete" => self.delete_job(&payload_id(&call)?),
                "jobs.events" => match call.metadata.get("job_id") {
                    Some(job_id) => self.events_text_for(job_id),
                    None => self.events_text(),
                },
                other => Err(DomainError::new(
                    ErrorKind::NotFound,
                    "JOB_ROUTE_UNKNOWN",
                    unknown_operation_message(other),
                )),
            }
        })
    }
}

fn fresh_metadata() -> std::collections::BTreeMap<String, String> {
    std::collections::BTreeMap::new()
}

fn json_output(status: u16, body: &str) -> OperationOutput {
    OperationOutput { status, payload: body.as_bytes().to_vec(), metadata: fresh_metadata() }
}

fn payload_id(call: &OperationCall) -> Result<String, DomainError> {
    if let Some(id) = call.metadata.get("job_id") {
        return Ok(id.clone());
    }
    let text = std::str::from_utf8(&call.payload).map_err(|_err| {
        DomainError::new(ErrorKind::InvalidInput, "JOB_ID_INVALID", "job id is not text")
    })?;
    Ok(text.trim().to_string())
}

fn validate_job_id(id: &str) -> Result<(), DomainError> {
    let valid = !id.is_empty()
        && id.len() <= 128
        && id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if valid {
        Ok(())
    } else {
        Err(DomainError::new(ErrorKind::InvalidInput, "JOB_ID_INVALID", "job id is invalid"))
    }
}

fn unknown_operation_message(operation: &str) -> &'static str {
    let _ = operation;
    "unknown job operation"
}

fn now_ms_system() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
}

const fn status_name(status: JobStatus) -> &'static str {
    match status {
        JobStatus::Pending => "pending",
        JobStatus::Processing => "processing",
        JobStatus::Completed => "completed",
        JobStatus::Failed => "failed",
        JobStatus::DeadLettered => "dead_lettered",
        _ => "unknown",
    }
}

const fn lane_name(lane: JobLane) -> &'static str {
    match lane {
        JobLane::Vip => "vip",
        JobLane::Standard => "standard",
        _ => "unknown",
    }
}

fn render_record(record: &JobRecord) -> String {
    let callback = match &record.callback_url {
        Some(url) => format!("\"{}\"", json_escape(url)),
        None => String::from("null"),
    };
    format!(
        "{{\"id\":\"{}\",\"lane\":\"{}\",\"status\":\"{}\",\"attempts\":{},\"updated_at_ms\":{},\"callback_url\":{}}}",
        json_escape(&record.id),
        lane_name(record.lane),
        status_name(record.status),
        record.attempts,
        record.updated_at_ms,
        callback,
    )
}

fn sanitize_sse_id(job_id: &str) -> String {
    job_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn json_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if ch.is_control() => {
                let _ = write!(out, "\\u{:04x}", u32::from(ch));
            }
            ch => out.push(ch),
        }
    }
    out
}
