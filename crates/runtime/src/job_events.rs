//! Bounded multi-subscriber fan-out for job status events.

use std::collections::{BTreeMap, VecDeque};

use crate::jobs::{JobQueue, JobStatusEvent};

/// Default number of events retained per subscriber.
pub const DEFAULT_JOB_EVENT_CAP: usize = 64;

/// Fan-out broker that keeps one independent buffer per subscriber.
///
/// # Examples
///
/// ```
/// use orion_runtime::JobEventBroker;
///
/// let mut broker = JobEventBroker::new();
/// let first = broker.subscribe();
/// assert!(broker.drain(first).is_empty());
/// ```
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct JobEventBroker {
    subscribers: BTreeMap<usize, VecDeque<JobStatusEvent>>,
    next_id: usize,
    cap: usize,
}

impl Default for JobEventBroker {
    fn default() -> Self {
        Self::new()
    }
}

impl JobEventBroker {
    /// Creates a broker with [`DEFAULT_JOB_EVENT_CAP`] events per subscriber.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_runtime::JobEventBroker;
    ///
    /// let broker = JobEventBroker::new();
    /// assert!(format!("{broker:?}").contains("JobEventBroker"));
    /// ```
    pub fn new() -> Self {
        Self {
            subscribers: BTreeMap::new(),
            next_id: 0,
            cap: DEFAULT_JOB_EVENT_CAP,
        }
    }

    /// Creates a broker retaining `cap` events per subscriber (minimum 1).
    #[must_use]
    pub fn new_with_capacity(cap: usize) -> Self { Self { subscribers: BTreeMap::new(), next_id: 0, cap: cap.max(1) } }

    /// Sets the per-subscriber retention cap (minimum 1).
    #[must_use]
    pub fn with_capacity(mut self, cap: usize) -> Self { self.cap = cap.max(1); self }

    /// Registers a subscriber and returns its stable identifier.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_runtime::JobEventBroker;
    ///
    /// let mut broker = JobEventBroker::new();
    /// let first = broker.subscribe();
    /// let second = broker.subscribe();
    /// assert_ne!(first, second);
    /// ```
    pub fn subscribe(&mut self) -> usize {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        self.subscribers.insert(id, VecDeque::new());
        id
    }

    /// Removes a subscriber and reports whether it existed.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_runtime::JobEventBroker;
    ///
    /// let mut broker = JobEventBroker::new();
    /// let id = broker.subscribe();
    /// assert!(broker.unsubscribe(id));
    /// ```
    pub fn unsubscribe(&mut self, id: usize) -> bool {
        self.subscribers.remove(&id).is_some()
    }

    /// Publishes one event to every subscriber, evicting the oldest per buffer.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_runtime::{JobEventBroker, JobStatus, JobStatusEvent};
    ///
    /// let mut broker = JobEventBroker::new();
    /// let id = broker.subscribe();
    /// broker.publish(&JobStatusEvent {
    ///     job_id: String::from("j1"),
    ///     status: JobStatus::Pending,
    ///     detail: String::from("enqueued"),
    /// });
    /// assert_eq!(broker.drain(id).len(), 1);
    /// ```
    pub fn publish(&mut self, event: &JobStatusEvent) {
        for buffer in self.subscribers.values_mut() {
            if buffer.len() >= self.cap {
                let _ = buffer.pop_front();
            }
            buffer.push_back(JobStatusEvent::clone(event));
        }
    }

    /// Drains one subscriber without touching any other buffer.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_runtime::{JobEventBroker, JobStatus, JobStatusEvent};
    ///
    /// let mut broker = JobEventBroker::new();
    /// let first = broker.subscribe();
    /// let second = broker.subscribe();
    /// broker.publish(&JobStatusEvent {
    ///     job_id: String::from("j1"),
    ///     status: JobStatus::Pending,
    ///     detail: String::from("enqueued"),
    /// });
    /// assert_eq!(broker.drain(first).len(), 1);
    /// assert_eq!(broker.drain(second).len(), 1);
    /// assert!(broker.drain(first).is_empty());
    /// ```
    pub fn drain(&mut self, id: usize) -> Vec<JobStatusEvent> {
        self.subscribers
            .get_mut(&id)
            .map(|buffer| buffer.drain(..).collect())
            .unwrap_or_default()
    }
}

impl JobQueue {
    /// Registers a new observer of job status events.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_runtime::JobQueue;
    ///
    /// let mut queue = JobQueue::default();
    /// let id = queue.subscribe();
    /// assert!(queue.drain_subscriber(id).is_empty());
    /// ```
    pub fn subscribe(&mut self) -> usize {
        self.broker.subscribe()
    }

    /// Drains one observer without affecting other subscribers.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_runtime::JobQueue;
    ///
    /// let mut queue = JobQueue::default();
    /// let id = queue.subscribe();
    /// assert!(queue.drain_subscriber(id).is_empty());
    /// ```
    pub fn drain_subscriber(&mut self, id: usize) -> Vec<JobStatusEvent> {
        self.broker.drain(id)
    }

    /// Removes an observer; reports whether it existed.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_runtime::JobQueue;
    ///
    /// let mut queue = JobQueue::default();
    /// let id = queue.subscribe();
    /// assert!(queue.unsubscribe(id));
    /// assert!(!queue.unsubscribe(id));
    /// ```
    pub fn unsubscribe(&mut self, id: usize) -> bool {
        self.broker.unsubscribe(id)
    }
}
