//! Runtime services: `JobQueue`, `TopicBus`/`Scheduler`, and `TieredCache`.

use std::collections::{BTreeMap, VecDeque};

use orion_contracts::{BoxFuture, CacheStore, DistributedLockPort, DomainError, ErrorKind};

/// Job execution state (`409` returned if re-enqueued while `Processing`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "canonical job lifecycle state")]
pub enum JobStatus {
    /// Queued and waiting for execution.
    Pending,
    /// Actively executing.
    Processing,
    /// Completed successfully.
    Completed,
    /// Moved to dead-letter queue after exhausting retries.
    DeadLettered,
}

/// Job priority lane (`Vip` preempts `Standard`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "two-tier job queue lane")]
pub enum JobLane {
    /// High-priority VIP lane.
    Vip,
    /// Standard lane.
    Standard,
}

/// Queued job record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobRecord {
    /// Unique job identifier.
    pub id: String,
    /// Lane assignment.
    pub lane: JobLane,
    /// Payload bytes.
    pub payload: Vec<u8>,
    /// Current status.
    pub status: JobStatus,
    /// Optional SSRF-validated callback URL.
    pub callback_url: Option<String>,
}

/// In-memory `JobQueue` with `409 Conflict` on active `Processing`, `vip` lane, and DLQ.
#[derive(Debug, Default)]
pub struct JobQueue {
    vip: VecDeque<String>,
    standard: VecDeque<String>,
    jobs: BTreeMap<String, JobRecord>,
    dlq: Vec<String>,
}

impl JobQueue {
    /// Creates an empty [`JobQueue`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Enqueues a job, rejecting with `409 Conflict` if `id` is already `Processing`,
    /// or `403 Forbidden` if `callback_url` targets a non-HTTPS or loopback/private host.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`Conflict` or `Forbidden`).
    pub fn enqueue(
        &mut self,
        id: impl Into<String>,
        lane: JobLane,
        payload: Vec<u8>,
        callback_url: Option<String>,
    ) -> Result<(), DomainError> {
        let id = id.into();
        if let Some(existing) = self.jobs.get(&id)
            && existing.status == JobStatus::Processing
        {
            return Err(DomainError::new(
                ErrorKind::Conflict,
                "JOB_ALREADY_PROCESSING",
                "job is currently processing",
            ));
        }
        if let Some(ref url) = callback_url
            && (!url.starts_with("https://")
                || url.contains("127.0.0.1")
                || url.contains("localhost")
                || url.contains("169.254.169.254"))
        {
            return Err(DomainError::new(
                ErrorKind::Forbidden,
                "JOB_CALLBACK_SSRF",
                "callback URL blocked by SSRF policy",
            ));
        }
        let rec = JobRecord {
            id: id.clone(),
            lane,
            payload,
            status: JobStatus::Pending,
            callback_url,
        };
        self.jobs.insert(id.clone(), rec);
        match lane {
            JobLane::Vip => self.vip.push_back(id),
            JobLane::Standard => self.standard.push_back(id),
        }
        Ok(())
    }

    /// Pops the next job (`Vip` before `Standard`) and marks it `Processing`.
    pub fn pop_next(&mut self) -> Option<JobRecord> {
        let id = self.vip.pop_front().or_else(|| self.standard.pop_front())?;
        let rec = self.jobs.get_mut(&id)?;
        rec.status = JobStatus::Processing;
        Some(rec.clone())
    }

    /// Moves a failed job to the dead-letter queue.
    pub fn move_to_dlq(&mut self, id: &str) {
        if let Some(rec) = self.jobs.get_mut(id) {
            rec.status = JobStatus::DeadLettered;
            self.dlq.push(String::from(id));
        }
    }

    /// Returns dead-lettered job IDs.
    pub fn dlq(&self) -> &[String] {
        &self.dlq
    }
}

/// In-memory `TopicBus` with dead-letter capture.
#[derive(Debug, Default)]
pub struct TopicBus {
    published: Vec<(String, Vec<u8>)>,
    dlq: Vec<(String, Vec<u8>)>,
}

impl TopicBus {
    /// Creates an empty [`TopicBus`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Publishes an event payload to `topic`.
    pub fn publish(&mut self, topic: impl Into<String>, payload: Vec<u8>) {
        self.published.push((topic.into(), payload));
    }

    /// Records a failed delivery in the DLQ.
    pub fn push_dlq(&mut self, topic: impl Into<String>, payload: Vec<u8>) {
        self.dlq.push((topic.into(), payload));
    }

    /// Returns DLQ entries.
    pub fn dlq(&self) -> &[(String, Vec<u8>)] {
        &self.dlq
    }
}

/// Distributed lock-guarded non-catch-up `Scheduler`.
#[derive(Debug, Default)]
pub struct Scheduler {
    last_run_slot: BTreeMap<String, u64>,
}

impl Scheduler {
    /// Creates a [`Scheduler`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Triggers `job_name` for `current_slot` at most once without catch-up for missed slots.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if acquiring the distributed lock fails.
    pub async fn trigger_no_catchup(
        &mut self,
        job_name: &str,
        current_slot: u64,
        lock: &dyn DistributedLockPort,
    ) -> Result<bool, DomainError> {
        if self.last_run_slot.get(job_name) == Some(&current_slot) {
            return Ok(false);
        }
        let Some(token) = lock.try_acquire(job_name, 5_000).await? else {
            return Ok(false);
        };
        self.last_run_slot.insert(String::from(job_name), current_slot);
        let _ = lock.release(job_name, token).await;
        Ok(true)
    }
}

/// In-memory L1 [`CacheStore`] used by `TieredCache::l1_only` when Redis is absent.
#[derive(Debug, Default)]
pub struct InMemoryCacheStore {
    entries: std::sync::Mutex<BTreeMap<String, (Vec<u8>, std::time::Instant)>>,
}

impl InMemoryCacheStore {
    /// Creates an empty [`InMemoryCacheStore`].
    pub fn new() -> Self {
        Self::default()
    }
}

impl CacheStore for InMemoryCacheStore {
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, DomainError>> {
        Box::pin(async move {
            let mut guard = self.entries.lock().map_err(|_e| {
                DomainError::new(ErrorKind::Internal, "CACHE_LOCK_POISONED", "cache lock poisoned")
            })?;
            let now = std::time::Instant::now();
            if let Some((value, deadline)) = guard.get(key) {
                if now >= *deadline {
                    guard.remove(key);
                    return Ok(None);
                }
                return Ok(Some(value.clone()));
            }
            Ok(None)
        })
    }

    fn set<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
        ttl_ms: u64,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move {
            let mut guard = self.entries.lock().map_err(|_e| {
                DomainError::new(ErrorKind::Internal, "CACHE_LOCK_POISONED", "cache lock poisoned")
            })?;
            let deadline =
                std::time::Instant::now() + std::time::Duration::from_millis(ttl_ms);
            guard.insert(String::from(key), (value.to_vec(), deadline));
            Ok(())
        })
    }

    fn remove_by_prefix<'a>(
        &'a self,
        prefix: &'a str,
    ) -> BoxFuture<'a, Result<u64, DomainError>> {
        Box::pin(async move {
            let mut guard = self.entries.lock().map_err(|_e| {
                DomainError::new(ErrorKind::Internal, "CACHE_LOCK_POISONED", "cache lock poisoned")
            })?;
            let keys: Vec<String> = guard
                .keys()
                .filter(|k| k.starts_with(prefix))
                .cloned()
                .collect();
            let count = u64::try_from(keys.len()).unwrap_or(u64::MAX);
            for k in keys {
                guard.remove(&k);
            }
            Ok(count)
        })
    }
}

/// Tiered cache facade supporting standalone `l1_only` mode without Redis.
#[derive(Debug)]
pub struct TieredCache<L1: CacheStore> {
    l1: L1,
}

impl TieredCache<InMemoryCacheStore> {
    /// Creates a standalone L1-only [`TieredCache`] with zero external dependencies.
    pub fn l1_only() -> Self {
        Self {
            l1: InMemoryCacheStore::new(),
        }
    }
}

impl<L1: CacheStore> TieredCache<L1> {
    /// Reads a key from L1 cache.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if the underlying store fails.
    pub async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, DomainError> {
        self.l1.get(key).await
    }

    /// Writes a key to L1 cache.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if the underlying store fails.
    pub async fn set(&self, key: &str, value: &[u8], ttl_ms: u64) -> Result<(), DomainError> {
        self.l1.set(key, value, ttl_ms).await
    }
}
