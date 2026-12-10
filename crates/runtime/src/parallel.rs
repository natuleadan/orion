//! Bounded-concurrency scoped parallel executor for `orion-runtime` (`feature = "parallel"`).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use orion_contracts::{CancellationToken, DomainError, ErrorKind};
use orion_resilience::TimeoutClass;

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

    /// Streams `items` through `map` workers into `reduce` on the
    /// calling thread, without materializing mapped results.
    ///
    /// A panicking mapper item is counted in `map_failures` and
    /// skipped; other items keep flowing. Cancellation stops the
    /// producer and worker pickup: already-emitted results stay
    /// reduced, in-flight items finish or are abandoned at pickup
    /// boundaries, and no worker outlives the call. A pre-cancelled
    /// token emits nothing. On cancellation, items already received
    /// by a worker, still buffered, or never sent are discarded
    /// uncounted — `emitted` counts only reduced items, so
    /// `emitted + map_failures` need not equal the input length.
    /// Results reach the reducer in completion order, which is
    /// unspecified for non-commutative reducers.
    ///
    /// # Panics
    ///
    /// Propagates a reducer panic after aborting the stream (the
    /// caller's token is cancelled as the abort signal).
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_contracts::CancellationToken;
    /// use orion_runtime::ParallelExecutor;
    ///
    /// let executor = ParallelExecutor::new(2);
    /// let outcome = executor.fan_out_reduce_stream(
    ///     vec![1_i32, 2, 3],
    ///     |value| value * 10,
    ///     |acc: &mut i32, value| *acc += value,
    ///     0_i32,
    ///     &CancellationToken::new(),
    /// );
    /// assert_eq!(outcome.result, 60);
    /// assert_eq!(outcome.emitted, 3);
    /// ```
    #[must_use]
    pub fn fan_out_reduce_stream<T, R, A, F, Red>(
        &self,
        items: Vec<T>,
        map: F,
        mut reduce: Red,
        initial: A,
        cancel: &CancellationToken,
    ) -> MapReduceOutcome<A>
    where
        T: Send,
        R: Send,
        F: Fn(T) -> R + Sync,
        Red: FnMut(&mut A, R),
    {
        let mut acc = initial;
        let (emitted, map_failures, cancelled) =
            self.run_stream(items, &map, cancel, &mut |item| {
                reduce(&mut acc, item);
            });
        MapReduceOutcome { result: acc, emitted, map_failures, cancelled }
    }

    /// Streams `items` through `f` for side effects, discarding outputs.
    ///
    /// Same cancellation and mapper-panic accounting as
    /// [`ParallelExecutor::fan_out_reduce_stream`], without a reducer.
    #[must_use]
    pub fn stream_for_each<T, F>(
        &self,
        items: Vec<T>,
        f: F,
        cancel: &CancellationToken,
    ) -> MapReduceOutcome<()>
    where
        T: Send,
        F: Fn(T) + Sync,
    {
        let (emitted, map_failures, cancelled) =
            self.run_stream(items, &f, cancel, &mut |()| {});
        MapReduceOutcome { result: (), emitted, map_failures, cancelled }
    }

    fn run_stream<T, R, F>(
        self,
        items: Vec<T>,
        map: &F,
        cancel: &CancellationToken,
        on_item: &mut dyn FnMut(R),
    ) -> (usize, usize, bool)
    where
        T: Send,
        R: Send,
        F: Fn(T) -> R + Sync,
    {
        let bound = self.max_concurrency.saturating_mul(2).max(1);
        let (work_tx, work_rx) = mpsc::sync_channel::<T>(bound);
        let (res_tx, res_rx) = mpsc::sync_channel::<Option<R>>(bound);
        let failures = AtomicUsize::new(0);
        let work_rx = Arc::new(std::sync::Mutex::new(work_rx));
        let scoped = thread::scope(|scope| {
            let producer_cancel = cancel.clone();
            scope.spawn(move || {
                let mut iter = items.into_iter();
                'send: for item in iter.by_ref() {
                    let mut pending = Some(item);
                    while let Some(current) = pending.take() {
                        if producer_cancel.is_cancelled() {
                            break 'send;
                        }
                        match work_tx.try_send(current) {
                            Ok(()) => {}
                            Err(mpsc::TrySendError::Full(item)) => {
                                std::thread::sleep(Duration::from_millis(1));
                                pending = Some(item);
                            }
                            Err(mpsc::TrySendError::Disconnected(_)) => break 'send,
                        }
                    }
                }
            });
            for _ in 0..self.max_concurrency {
                let work_rx = Arc::clone(&work_rx);
                let res_tx = res_tx.clone();
                let failures = &failures;
                let worker_cancel = cancel.clone();
                scope.spawn(move || loop {
                    if worker_cancel.is_cancelled() {
                        break;
                    }
                    let next = {
                        let guard = work_rx.lock().expect("work channel lock poisoned");
                        guard.recv()
                    };
                    let Ok(item) = next else { break };
                    if worker_cancel.is_cancelled() {
                        break;
                    }
                    let mapped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        map(item)
                    }));
                    if let Ok(value) = mapped {
                        let _ = res_tx.send(Some(value));
                    } else {
                        failures.fetch_add(1, Ordering::SeqCst);
                        let _ = res_tx.send(None);
                    }
                });
            }
            drop(res_tx);
            let mut emitted = 0_usize;
            let mut reducer_payload = None;
            loop {
                match res_rx.recv() {
                    Ok(Some(value)) => {
                        let reduced =
                            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                on_item(value);
                            }));
                        match reduced {
                            Ok(()) => emitted += 1,
                            Err(payload) => {
                                reducer_payload = Some(payload);
                                // Abort: producers/workers observe the
                                // shared token and stop; dropping the
                                // receiver below disconnects senders.
                                cancel.cancel();
                                break;
                            }
                        }
                    }
                    Ok(None) => {}
                    Err(_) => break,
                }
            }
            drop(res_rx);
            (emitted, failures.load(Ordering::SeqCst), cancel.is_cancelled(), reducer_payload)
        });
        let (emitted, map_failures, cancelled, reducer_payload) = scoped;
        if let Some(payload) = reducer_payload {
            std::panic::resume_unwind(payload);
        }
        (emitted, map_failures, cancelled)
    }

    /// Runs `f` on a detached thread bounded by a [`TimeoutClass`] budget.
    ///
    /// The budget resolves through `TimeoutPolicy::default()`; use
    /// [`TimeoutClass::CustomMs`] for deployment-specific budgets
    /// (`CustomMs(0)` times out immediately). On timeout the worker
    /// thread keeps running detached (cooperative cancellation is
    /// the caller's token job); its late result is discarded. A
    /// panicking closure surfaces as [`ErrorKind::Internal`] with its
    /// payload discarded, matching the panic-isolation boundary used
    /// across the workspace.
    ///
    /// # Panics
    ///
    /// Propagates a panic if the OS refuses to spawn the worker thread.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_resilience::TimeoutClass;
    /// use orion_runtime::ParallelExecutor;
    ///
    /// let executor = ParallelExecutor::new(2);
    /// assert_eq!(executor.do_with_timeout(TimeoutClass::Fast, || 42_i32), Ok(42));
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Timeout`] when the budget elapses, or
    /// [`ErrorKind::Internal`] when the closure panics.
    pub fn do_with_timeout<T, F>(self, class: TimeoutClass, f: F) -> Result<T, DomainError>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        let budget = Duration::from_millis(
            orion_resilience::TimeoutPolicy::default().budget_ms(class),
        );
        let (tx, rx) = mpsc::channel::<T>();
        thread::spawn(move || {
            let _ = tx.send(f());
        });
        match rx.recv_timeout(budget) {
            Ok(value) => Ok(value),
            Err(mpsc::RecvTimeoutError::Timeout) => Err(DomainError::new(
                ErrorKind::Timeout,
                "RUNTIME_DO_TIMEOUT",
                "execution exceeded timeout budget",
            )),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(DomainError::new(
                ErrorKind::Internal,
                "RUNTIME_DO_PANICKED",
                "execution panicked",
            )),
        }
    }
}

/// Streaming outcome: reduced value plus observable accounting.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MapReduceOutcome<A> {
    /// Final reducer accumulator (or `()` for `stream_for_each`).
    pub result: A,
    /// Items successfully mapped and reduced.
    pub emitted: usize,
    /// Items whose mapper panicked (skipped, others unaffected).
    pub map_failures: usize,
    /// Whether the cancellation token was cancelled by return time.
    pub cancelled: bool,
}

#[cfg(test)]
mod tests {
    use orion_contracts::{CancellationToken, ErrorKind};
    use orion_resilience::TimeoutClass;

    use super::ParallelExecutor;

    #[test]
    fn stream_reduce_skips_panicking_mappers_and_stays_bounded() {
        let executor = ParallelExecutor::new(2);
        let outcome = executor.fan_out_reduce_stream(
            vec![1_i32, 2, 3, 4],
            |value| {
                assert!(value != 3, "mapper boom");
                value * 10
            },
            |acc, value| *acc += value,
            0_i32,
            &CancellationToken::new(),
        );
        assert_eq!(outcome.result, 70, "1+2+4 mapped x10, panicking 3 skipped");
        assert_eq!(outcome.emitted, 3);
        assert_eq!(outcome.map_failures, 1);
        assert!(!outcome.cancelled);
    }

    #[test]
    fn stream_pre_cancelled_emits_nothing() {
        let executor = ParallelExecutor::new(2);
        let token = CancellationToken::new();
        token.cancel();
        let outcome = executor.stream_for_each(vec![1_i32, 2, 3], |_| {}, &token);
        assert_eq!(outcome.emitted, 0);
        assert!(outcome.cancelled, "pre-cancelled token observed");
    }

    #[test]
    fn reducer_panic_aborts_stream_and_propagates_without_deadlock() {
        let executor = ParallelExecutor::new(2);
        let items: Vec<i32> = (0..100).collect();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            executor.fan_out_reduce_stream(
                items,
                |value| value,
                |acc: &mut i32, value| {
                    assert!(*acc < 3, "reducer boom");
                    *acc += value;
                },
                0_i32,
                &CancellationToken::new(),
            )
        }));
        assert!(result.is_err(), "reducer panic propagates instead of hanging the stream");
    }

    #[test]
    fn timeout_wrapper_bounds_slow_work_and_isolates_panics() {
        let executor = ParallelExecutor::new(2);
        let slow = executor.do_with_timeout(TimeoutClass::CustomMs(10), || {
            std::thread::sleep(std::time::Duration::from_millis(200));
            1_i32
        });
        assert_eq!(slow.expect_err("slow work times out").kind(), ErrorKind::Timeout);

        let panicked = executor.do_with_timeout(TimeoutClass::Standard, || -> i32 {
            panic!("worker boom")
        });
        assert_eq!(panicked.expect_err("panic isolated").kind(), ErrorKind::Internal);

        assert_eq!(executor.do_with_timeout(TimeoutClass::Fast, || 42_i32), Ok(42));
    }
}
