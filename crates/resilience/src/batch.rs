//! Deterministic bounded batch sizing and slow-task draining.

use alloc::vec::Vec;

use crate::error::ResilienceError;

/// One queued task with an explicit completion deadline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingTask {
    id: u64,
    due_ms: u64,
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
        Ok(Self { max_batch, pending: Vec::new() })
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
    pub fn enqueue(&mut self, id: u64, due_ms: u64) {
        self.pending.push(PendingTask { id, due_ms });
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
}
