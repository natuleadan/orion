//! Bounded-concurrency scoped parallel executor for `orion-runtime` (`feature = "parallel"`).

use std::thread;

/// Executes bounded-concurrency synchronous work waves using [`std::thread::scope`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParallelExecutor {
    max_concurrency: usize,
}

impl Default for ParallelExecutor {
    fn default() -> Self {
        Self::new(4)
    }
}

impl ParallelExecutor {
    /// Creates a [`ParallelExecutor`] clamping `0` to `1`.
    #[must_use]
    pub const fn new(max_concurrency: usize) -> Self {
        Self {
            max_concurrency: if max_concurrency == 0 { 1 } else { max_concurrency },
        }
    }

    /// Returns the configured maximum concurrency bound.
    #[must_use]
    pub const fn max_concurrency(self) -> usize {
        self.max_concurrency
    }

    /// Executes `f` across `items` in bounded chunks of `max_concurrency`, preserving input order.
    ///
    /// # Panics
    /// Propagates a panic from any worker task with its original payload.
    pub fn map_bounded<T, R, F>(&self, items: Vec<T>, f: F) -> Vec<R>
    where
        T: Send,
        R: Send,
        F: Fn(T) -> R + Sync,
    {
        if items.is_empty() {
            return Vec::new();
        }
        let mut results = Vec::with_capacity(items.len());
        let mut iter = items.into_iter();
        loop {
            let mut batch = Vec::with_capacity(self.max_concurrency);
            for item in iter.by_ref().take(self.max_concurrency) {
                batch.push(item);
            }
            if batch.is_empty() {
                break;
            }
            let chunk_results = thread::scope(|scope| {
                let mut handles = Vec::with_capacity(batch.len());
                for item in batch {
                    let func = &f;
                    handles.push(scope.spawn(move || func(item)));
                }
                let mut out = Vec::with_capacity(handles.len());
                for handle in handles {
                    match handle.join() {
                        Ok(val) => out.push(val),
                        Err(payload) => std::panic::resume_unwind(payload),
                    }
                }
                out
            });
            results.extend(chunk_results);
        }
        results
    }

    /// Executes ordered DAG `waves` sequentially, running each wave's items with bounded concurrency.
    pub fn run_waves<T, R, F>(&self, waves: Vec<Vec<T>>, f: F) -> Vec<Vec<R>>
    where
        T: Send,
        R: Send,
        F: Fn(T) -> R + Sync,
    {
        waves
            .into_iter()
            .map(|wave| self.map_bounded(wave, &f))
            .collect()
    }
}
