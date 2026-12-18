//! Code-first tuning for the async runtime hosting an Orion application.

use std::time::Duration;

use orion_contracts::{DomainError, ErrorKind};

use crate::runtime_metrics::RuntimeMetricsSnapshot;

fn invalid(code: &'static str) -> DomainError {
    DomainError::new(ErrorKind::InvalidInput, code, "invalid runtime tuning")
}

/// Opt-in runtime tuning; every unset field keeps the runtime default.
///
/// # Examples
///
/// ```
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use orion_facade::RuntimeTuning;
/// let tuning = RuntimeTuning::new().with_worker_threads(1);
/// let runtime = tuning.build_runtime()?;
/// runtime.shutdown_timeout(std::time::Duration::from_millis(10));
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct RuntimeTuning {
    /// Worker thread count (`None` uses the runtime default).
    pub worker_threads: Option<usize>,
    /// Maximum blocking-pool threads (`None` uses the runtime default).
    pub max_blocking_threads: Option<usize>,
    /// Worker thread name (`None` uses the runtime default).
    pub thread_name: Option<String>,
    /// Event-poll interval in ticks (`None` uses the runtime default).
    pub event_interval: Option<u32>,
    /// Global-queue interval in ticks (`None` lets the runtime auto-tune).
    pub global_queue_interval: Option<u32>,
    /// Worker thread stack size in bytes (`None` uses the runtime default).
    pub thread_stack_size: Option<usize>,
    /// Idle blocking-pool thread lifetime before exit (`None` uses the runtime default).
    pub thread_keep_alive: Option<Duration>,
    /// I/O driver selection (`None` leaves selection to `enable_all` semantics).
    pub enable_io: Option<bool>,
    /// Time driver selection (`None` leaves selection to `enable_all` semantics).
    pub enable_time: Option<bool>,
    /// Maximum I/O events processed per driver tick (`None` uses the runtime default).
    pub max_io_events_per_tick: Option<usize>,
    /// Maximum I/O events processed per busy driver tick (`None` uses the runtime default).
    pub max_io_events_per_busy_tick: Option<usize>,
}

/// Tuned runtime created by [`RuntimeTuning::build_runtime`].
///
/// Wraps the runtime so the public API stays independent of the concrete
/// executor type.
///
/// # Examples
///
/// ```
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use orion_facade::RuntimeTuning;
/// let runtime = RuntimeTuning::default().build_runtime()?;
/// let answer = runtime.block_on(async { 40 + 2 });
/// assert_eq!(answer, 42, "block_on drives the future");
/// runtime.shutdown_timeout(std::time::Duration::from_millis(10));
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct TunedRuntime {
    inner: tokio::runtime::Runtime,
}

impl TunedRuntime {
    /// Runs a future to completion on the tuned runtime.
    pub fn block_on<F: std::future::Future>(&self, future: F) -> F::Output {
        self.inner.block_on(future)
    }

    /// Returns a snapshot of the runtime's stable scheduling metrics.
    #[must_use]
    pub fn metrics(&self) -> RuntimeMetricsSnapshot {
        let metrics = self.inner.metrics();
        RuntimeMetricsSnapshot {
            workers: metrics.num_workers(),
            alive_tasks: metrics.num_alive_tasks(),
            global_queue_depth: metrics.global_queue_depth(),
        }
    }

    /// Shuts the runtime down, waiting up to `timeout` for blocking work.
    pub fn shutdown_timeout(self, timeout: std::time::Duration) {
        self.inner.shutdown_timeout(timeout);
    }
}

impl RuntimeTuning {
    /// Creates tuning with every field unset.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            worker_threads: None,
            max_blocking_threads: None,
            thread_name: None,
            event_interval: None,
            global_queue_interval: None,
            thread_stack_size: None,
            thread_keep_alive: None,
            enable_io: None,
            enable_time: None,
            max_io_events_per_tick: None,
            max_io_events_per_busy_tick: None,
        }
    }

    /// Sets the worker thread count.
    #[must_use]
    pub const fn with_worker_threads(mut self, workers: usize) -> Self {
        self.worker_threads = Some(workers);
        self
    }

    /// Sets the maximum blocking-pool thread count.
    #[must_use]
    pub const fn with_max_blocking_threads(mut self, max: usize) -> Self {
        self.max_blocking_threads = Some(max);
        self
    }

    /// Sets the worker thread name.
    #[must_use]
    pub fn with_thread_name(mut self, name: impl Into<String>) -> Self {
        self.thread_name = Some(name.into());
        self
    }

    /// Sets the event-poll interval in ticks.
    #[must_use]
    pub const fn with_event_interval(mut self, interval: u32) -> Self {
        self.event_interval = Some(interval);
        self
    }

    /// Sets the global-queue check interval in ticks.
    #[must_use]
    pub const fn with_global_queue_interval(mut self, interval: u32) -> Self {
        self.global_queue_interval = Some(interval);
        self
    }

    /// Sets the worker thread stack size in bytes.
    #[must_use]
    pub const fn with_thread_stack_size(mut self, bytes: usize) -> Self {
        self.thread_stack_size = Some(bytes);
        self
    }

    /// Sets how long idle blocking-pool threads stay alive before exiting.
    #[must_use]
    pub const fn with_thread_keep_alive(mut self, keep_alive: Duration) -> Self {
        self.thread_keep_alive = Some(keep_alive);
        self
    }

    /// Enables only the I/O driver (see [`Self::build_runtime`] driver selection).
    #[must_use]
    pub const fn with_io_driver(mut self) -> Self {
        self.enable_io = Some(true);
        self
    }

    /// Disables the I/O driver (see [`Self::build_runtime`] driver selection).
    #[must_use]
    pub const fn without_io_driver(mut self) -> Self {
        self.enable_io = Some(false);
        self
    }

    /// Enables only the time driver (see [`Self::build_runtime`] driver selection).
    #[must_use]
    pub const fn with_time_driver(mut self) -> Self {
        self.enable_time = Some(true);
        self
    }

    /// Sets the maximum I/O events processed per driver tick.
    #[must_use]
    pub const fn with_max_io_events_per_tick(mut self, capacity: usize) -> Self {
        self.max_io_events_per_tick = Some(capacity);
        self
    }

    /// Sets the maximum I/O events processed per busy driver tick.
    #[must_use]
    pub const fn with_max_io_events_per_busy_tick(mut self, capacity: usize) -> Self {
        self.max_io_events_per_busy_tick = Some(capacity);
        self
    }

    /// Disables the time driver (see [`Self::build_runtime`] driver selection).
    #[must_use]
    pub const fn without_time_driver(mut self) -> Self {
        self.enable_time = Some(false);
        self
    }

    /// Builds a multi-threaded [`TunedRuntime`], enabling every driver unless
    /// I/O or time selection was made explicit (then only the enabled
    /// drivers are enabled).
    ///
    /// # Examples
    ///
    /// ```
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use orion_facade::RuntimeTuning;
    /// let runtime = RuntimeTuning::default().build_runtime()?;
    /// runtime.shutdown_timeout(std::time::Duration::from_millis(10));
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    /// Returns [`ErrorKind::InvalidInput`] when a configured value is zero, or
    /// [`ErrorKind::Internal`] when the runtime cannot be created.
    pub fn build_runtime(&self) -> Result<TunedRuntime, DomainError> {
        if matches!(self.worker_threads, Some(0))
            || matches!(self.max_blocking_threads, Some(0))
            || matches!(self.event_interval, Some(0))
            || matches!(self.global_queue_interval, Some(0))
            || matches!(self.thread_stack_size, Some(0))
            || matches!(self.max_io_events_per_tick, Some(0))
            || matches!(self.max_io_events_per_busy_tick, Some(0))
        {
            return Err(invalid("RUNTIME_TUNING_INVALID"));
        }
        let mut builder = tokio::runtime::Builder::new_multi_thread();
        if self.enable_io.is_none() && self.enable_time.is_none() {
            builder.enable_all();
        } else {
            if self.enable_io == Some(true) {
                builder.enable_io();
            }
            if self.enable_time == Some(true) {
                builder.enable_time();
            }
        }
        if let Some(workers) = self.worker_threads {
            builder.worker_threads(workers);
        }
        if let Some(max) = self.max_blocking_threads {
            builder.max_blocking_threads(max);
        }
        if let Some(ref name) = self.thread_name {
            builder.thread_name(name);
        }
        if let Some(interval) = self.event_interval {
            builder.event_interval(interval);
        }
        if let Some(interval) = self.global_queue_interval {
            builder.global_queue_interval(interval);
        }
        if let Some(stack_size) = self.thread_stack_size {
            builder.thread_stack_size(stack_size);
        }
        if let Some(keep_alive) = self.thread_keep_alive {
            builder.thread_keep_alive(keep_alive);
        }
        if let Some(capacity) = self.max_io_events_per_tick {
            builder.max_io_events_per_tick(capacity);
        }
        if let Some(capacity) = self.max_io_events_per_busy_tick {
            builder.max_io_events_per_busy_tick(capacity);
        }
        builder
            .build()
            .map(|inner| TunedRuntime { inner })
            .map_err(|_err| DomainError::new(ErrorKind::Internal, "RUNTIME_BUILD_FAILED", "runtime build failed"))
    }
}

#[cfg(test)]
mod tests {
    use super::RuntimeTuning;

    #[test]
    fn defaults_keep_every_field_unset() {
        let tuning = RuntimeTuning::default();
        assert!(tuning.worker_threads.is_none(), "workers default to the runtime");
        assert!(tuning.max_blocking_threads.is_none(), "blocking default to the runtime");
        assert!(tuning.thread_name.is_none(), "name defaults to the runtime");
        assert!(tuning.event_interval.is_none(), "event interval defaults to the runtime");
        assert!(tuning.global_queue_interval.is_none(), "global interval defaults to the runtime");
        assert!(tuning.thread_stack_size.is_none(), "stack size defaults to the runtime");
        assert!(tuning.thread_keep_alive.is_none(), "keep-alive defaults to the runtime");
        assert!(tuning.enable_io.is_none(), "io selection defaults to enable_all");
        assert!(tuning.enable_time.is_none(), "time selection defaults to enable_all");
        assert!(tuning.max_io_events_per_tick.is_none(), "io event cap defaults to the runtime");
        assert!(tuning.max_io_events_per_busy_tick.is_none(), "busy io event cap defaults to the runtime");
        assert_eq!(tuning, RuntimeTuning::new(), "new matches default");
    }

    #[test]
    fn zero_values_are_rejected() {
        for tuning in [
            RuntimeTuning::new().with_worker_threads(0),
            RuntimeTuning::new().with_max_blocking_threads(0),
            RuntimeTuning::new().with_event_interval(0),
            RuntimeTuning::new().with_global_queue_interval(0),
            RuntimeTuning::new().with_thread_stack_size(0),
            RuntimeTuning::new().with_max_io_events_per_tick(0),
            RuntimeTuning::new().with_max_io_events_per_busy_tick(0),
        ] {
            let err = tuning.build_runtime().expect_err("zero tuning rejected");
            assert_eq!(err.code(), "RUNTIME_TUNING_INVALID", "stable validation code");
        }
    }

    #[test]
    fn worker_count_and_thread_name_reach_the_runtime() {
        let runtime = RuntimeTuning::new()
            .with_worker_threads(1)
            .with_max_blocking_threads(2)
            .with_thread_name("orion-tuning-test")
            .with_event_interval(17)
            .with_global_queue_interval(9)
            .build_runtime()
            .expect("tuned runtime builds");
        let workers = runtime.metrics().workers;
        assert_eq!(workers, 1, "configured worker count reaches the runtime");
        let name = runtime.block_on(async {
            tokio::spawn(async { std::thread::current().name().map(str::to_owned) })
                .await
                .expect("probe task")
        });
        assert_eq!(name.as_deref(), Some("orion-tuning-test"), "configured thread name reaches the worker");
        runtime.shutdown_timeout(std::time::Duration::from_millis(50));
    }
    #[test]
    fn driver_toggles_reach_the_runtime() {
        let toggles = RuntimeTuning::new()
            .with_io_driver()
            .without_time_driver()
            .with_thread_stack_size(1 << 20)
            .with_thread_keep_alive(std::time::Duration::from_secs(1));
        assert_eq!(toggles.enable_io, Some(true), "io toggle recorded");
        assert_eq!(toggles.enable_time, Some(false), "time toggle recorded");
        assert_eq!(toggles.thread_stack_size, Some(1 << 20), "stack size recorded");
        assert_eq!(toggles.thread_keep_alive, Some(std::time::Duration::from_secs(1)), "keep-alive recorded");
        let bare = RuntimeTuning::new()
            .without_io_driver()
            .without_time_driver()
            .build_runtime()
            .expect("driverless runtime builds");
        assert_eq!(bare.block_on(async { 7 }), 7, "driverless runtime still runs plain work");
        bare.shutdown_timeout(std::time::Duration::from_millis(50));

        let io_only = RuntimeTuning::new()
            .with_worker_threads(1)
            .with_io_driver()
            .build_runtime()
            .expect("io-only runtime builds");
        assert_eq!(io_only.block_on(async { 40 + 2 }), 42, "io-only runtime runs work");
        // Sleeping needs the time driver: with it disabled the call must fail
        // loudly inside the runtime instead of silently succeeding. Run it on
        // a side thread with a deadline so a regression cannot hang the suite.
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let slept = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    io_only.block_on(async {
                        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                    });
                }));
                let _ = tx.send(slept.is_err());
            });
            match rx.recv_timeout(std::time::Duration::from_secs(5)) {
                Ok(true) => {}
                Ok(false) => panic!("sleep succeeded without the time driver: toggle was ignored"),
                Err(error) => panic!("sleep without the time driver hung or vanished: {error}"),
            }
        });
        io_only.shutdown_timeout(std::time::Duration::from_millis(50));

        let time_only = RuntimeTuning::new()
            .with_worker_threads(1)
            .with_time_driver()
            .with_thread_stack_size(1 << 20)
            .build_runtime()
            .expect("time-only runtime builds");
        time_only.block_on(async {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        });
        time_only.shutdown_timeout(std::time::Duration::from_millis(50));
    }

}
