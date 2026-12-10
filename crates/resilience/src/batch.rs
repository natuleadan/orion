//! Deterministic bounded batch sizing and slow-task draining.

use alloc::vec::Vec;

use crate::error::ResilienceError;

/// One queued task with an explicit completion deadline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingTask {
    id: u64,
    due_ms: u64,
    enqueued_at_ms: u64,
}

/// Computes batch sizes not exceeding a configured maximum and drains queued tasks.
///
/// # Examples
///
/// ```
/// use orion_resilience::BatchExecutor;
///
/// if let Ok(executor) = BatchExecutor::try_new(4) {
///     assert_eq!(executor.chunk_len(10), 4);
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchExecutor {
    max_batch: usize,
    flush_after_ms: Option<u64>,
    pending: Vec<PendingTask>,
}

impl BatchExecutor {
    /// Creates an executor; a zero batch cannot make progress and is rejected.
    ///
    /// # Errors
    ///
    /// Returns [`ResilienceError::InvalidBatchSize`] when `max_batch` is zero.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_resilience::{BatchExecutor, ResilienceError};
    ///
    /// assert_eq!(BatchExecutor::try_new(0), Err(ResilienceError::InvalidBatchSize));
    /// ```
    pub const fn try_new(max_batch: usize) -> Result<Self, ResilienceError> {
        if max_batch == 0 {
            return Err(ResilienceError::InvalidBatchSize);
        }
        Ok(Self { max_batch, flush_after_ms: None, pending: Vec::new() })
    }

    /// Creates an executor additionally flushing by age: when the
    /// oldest pending task has waited at least `flush_after_ms`,
    /// [`BatchExecutor::drain_flushable`] releases a batch even if no
    /// task is due yet, so the last partial batch is never stranded
    /// waiting for more work. The caller owns the tick: nothing
    /// happens until `drain_flushable` is next called at or after
    /// the interval, even if no new work arrives. A flush interval
    /// of `0` always fills the batch while anything is pending.
    /// (Non-`const` because construction delegates to
    /// [`BatchExecutor::try_new`]'s `Result` match.)
    ///
    /// # Errors
    ///
    /// Returns [`ResilienceError::InvalidBatchSize`] when `max_batch` is zero.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_resilience::BatchExecutor;
    ///
    /// let mut executor = BatchExecutor::try_new_with_flush(2, 100)?;
    /// executor.enqueue_at(1, 1_000, 0);
    /// assert_eq!(executor.drain_flushable(50), Vec::<u64>::new());
    /// assert_eq!(executor.drain_flushable(100), vec![1]);
    /// # Ok::<(), orion_resilience::ResilienceError>(())
    /// ```
    pub fn try_new_with_flush(
        max_batch: usize,
        flush_after_ms: u64,
    ) -> Result<Self, ResilienceError> {
        match Self::try_new(max_batch) {
            Ok(mut executor) => {
                executor.flush_after_ms = Some(flush_after_ms);
                Ok(executor)
            }
            Err(error) => Err(error),
        }
    }

    /// Returns the configured flush interval in milliseconds, when set.
    #[must_use]
    pub const fn flush_after_ms(&self) -> Option<u64> {
        self.flush_after_ms
    }

    /// Returns the size of the next batch for `remaining` pending items.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_resilience::BatchExecutor;
    ///
    /// if let Ok(executor) = BatchExecutor::try_new(4) {
    ///     assert_eq!(executor.chunk_len(2), 2);
    /// }
    /// ```
    #[must_use]
    pub const fn chunk_len(&self, remaining: usize) -> usize {
        if remaining < self.max_batch {
            remaining
        } else {
            self.max_batch
        }
    }

    /// Queues `id` with completion deadline `due_ms`.
    ///
    /// The deadline doubles as the enqueue stamp for flush aging;
    /// prefer [`BatchExecutor::enqueue_at`] when the caller knows
    /// both instants.
    pub fn enqueue(&mut self, id: u64, due_ms: u64) {
        self.pending.push(PendingTask { id, due_ms, enqueued_at_ms: due_ms });
    }

    /// Queues `id` with deadline `due_ms`, stamped as enqueued at `now_ms`.
    pub fn enqueue_at(&mut self, id: u64, due_ms: u64, now_ms: u64) {
        self.pending.push(PendingTask { id, due_ms, enqueued_at_ms: now_ms });
    }

    /// Returns the number of tasks still queued.
    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Returns `true` when no tasks are queued.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    /// Drains tasks due at `now_ms`, at most `max_batch` per call, in submission order.
    ///
    /// Tasks with a later deadline stay queued even when an earlier task blocks
    /// the head of the queue, so repeated calls are deterministic and bounded.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_resilience::BatchExecutor;
    ///
    /// let mut executor = BatchExecutor::try_new(2)?;
    /// executor.enqueue(7, 100);
    /// assert_eq!(executor.drain(100), vec![7]);
    /// # Ok::<(), orion_resilience::ResilienceError>(())
    /// ```
    pub fn drain(&mut self, now_ms: u64) -> Vec<u64> {
        self.drain_due(now_ms)
    }

    /// Drains due tasks, then — when a flush interval is configured
    /// and the oldest pending task has waited at least that long —
    /// fills the batch with the oldest remaining tasks in submission
    /// order, so a trailing partial batch flushes by time even when
    /// no further work arrives.
    pub fn drain_flushable(&mut self, now_ms: u64) -> Vec<u64> {
        let mut drained = self.drain_due(now_ms);
        if drained.len() < self.max_batch {
            if let Some(flush_after_ms) = self.flush_after_ms {
                let aged = self.pending.first().is_some_and(|oldest| {
                    now_ms.saturating_sub(oldest.enqueued_at_ms) >= flush_after_ms
                });
                if aged {
                    while drained.len() < self.max_batch && !self.pending.is_empty() {
                        drained.push(self.pending.remove(0).id);
                    }
                }
            }
        }
        drained
    }

    fn drain_due(&mut self, now_ms: u64) -> Vec<u64> {
        let mut drained = Vec::new();
        let mut index = 0;
        while drained.len() < self.max_batch && index < self.pending.len() {
            if self.pending[index].due_ms <= now_ms {
                drained.push(self.pending.remove(index).id);
            } else {
                index += 1;
            }
        }
        drained
    }

    /// Closes the ledger and returns every pending id in submission order.
    ///
    /// This teardown is infallible and non-blocking; deadlines are ignored so
    /// no queued task is silently dropped. Dropping the executor without
    /// calling `close` discards the ledger with the same best-effort behaviour.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_resilience::BatchExecutor;
    ///
    /// let mut executor = BatchExecutor::try_new(2)?;
    /// executor.enqueue(7, 100);
    /// assert_eq!(executor.close(), vec![7]);
    /// # Ok::<(), orion_resilience::ResilienceError>(())
    /// ```
    #[must_use]
    pub fn close(self) -> Vec<u64> {
        self.pending.into_iter().map(|task| task.id).collect()
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::BatchExecutor;

    #[test]
    fn drain_and_close_are_deterministic() {
        let mut executor = BatchExecutor::try_new(2).expect("positive batch");
        executor.enqueue(10, 500);
        executor.enqueue(11, 100);
        executor.enqueue(12, 100);

        assert_eq!(executor.drain(99), Vec::<u64>::new());
        assert_eq!(executor.drain(100), vec![11, 12]);
        assert_eq!(executor.pending_len(), 1);
        assert_eq!(executor.drain(500), vec![10]);
        assert!(executor.is_empty(), "all due tasks were drained");

        executor.enqueue(20, 900);
        executor.enqueue(21, 10);
        assert_eq!(executor.close(), vec![20, 21]);
    }

    #[test]
    fn flush_by_age_releases_partial_batch_without_new_work() {
        let mut executor =
            BatchExecutor::try_new_with_flush(2, 100).expect("positive batch with flush");
        assert_eq!(executor.flush_after_ms(), Some(100));
        executor.enqueue_at(1, 1_000, 0);
        executor.enqueue_at(2, 1_000, 10);

        assert_eq!(executor.drain_flushable(50), Vec::<u64>::new(), "nothing due, nothing aged");
        assert_eq!(
            executor.drain_flushable(100),
            vec![1, 2],
            "oldest task aged 100ms flushes the partial batch"
        );

        executor.enqueue_at(3, 1_000, 200);
        executor.enqueue_at(4, 1_000, 210);
        executor.enqueue_at(5, 1_000, 220);
        assert_eq!(
            executor.drain_flushable(300),
            vec![3, 4],
            "flush fills at most one batch in submission order"
        );
        assert_eq!(executor.pending_len(), 1);

        // A due task later in the queue drains first; the aged head
        // (age 80 < 100) stays queued behind it.
        executor.enqueue_at(6, 250, 290);
        assert_eq!(executor.drain_flushable(300), vec![6], "due tasks preempt the flush fill");
        assert_eq!(executor.drain_flushable(320), vec![5], "head flushes once aged");
        assert!(executor.is_empty(), "all tasks drained");
    }

    #[test]
    fn without_flush_interval_drain_flushable_is_due_only() {
        let mut executor = BatchExecutor::try_new(4).expect("positive batch");
        assert_eq!(executor.flush_after_ms(), None);
        executor.enqueue_at(1, 1_000, 0);
        assert_eq!(
            executor.drain_flushable(9_999),
            vec![1],
            "aged task drains only because it is also due by then"
        );
    }
}
