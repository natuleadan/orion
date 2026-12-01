//! Thread-safe shared adapter for the priority job queue.

use std::sync::{Arc, Mutex};

use orion_contracts::{BoxFuture, DomainError, ErrorKind, JobQueuePort};

use crate::jobs::{JobLane, JobQueue};

/// Thread-safe shared [`JobQueue`] implementing [`JobQueuePort`].
///
/// # Examples
///
/// ```
/// use orion_runtime::job_shared::SharedJobQueue;
///
/// let shared = SharedJobQueue::default();
/// assert!(format!("{shared:?}").contains("SharedJobQueue"));
/// ```
#[derive(Debug, Clone, Default)]
pub struct SharedJobQueue(pub Arc<Mutex<JobQueue>>);

impl JobQueuePort for SharedJobQueue {
    fn enqueue<'a>(
        &'a self,
        queue: &'a str,
        payload: &'a [u8],
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move {
            let mut guard = self.0.lock().map_err(|_e| {
                DomainError::new(ErrorKind::Internal, "JOB_LOCK", "job queue lock poisoned")
            })?;
            let lane = if queue.eq_ignore_ascii_case("vip") {
                JobLane::Vip
            } else {
                JobLane::Standard
            };
            let seq = if guard.is_empty() { 0 } else { guard.len() };
            let id = format!("{queue}-{seq}-{}", payload.len());
            guard.enqueue(id, lane, None, 0)
        })
    }
}
