//! Deterministic bounded batch sizing.

use crate::error::ResilienceError;

/// Computes batch sizes not exceeding a configured maximum.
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchExecutor {
    max_batch: usize,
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
        Ok(Self { max_batch })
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
}
