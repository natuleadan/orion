//! Compensating saga workflow over runtime steps.
//!
//! Steps run in declaration order; the first failure unwinds the
//! already-completed steps in reverse through their compensations.
//! A compensation failure replaces the original step failure as the
//! surfaced error, so callers always see the failure that prevented
//! a clean unwind.

use std::sync::Arc;
use std::time::Duration;

use orion_contracts::BoxFuture;

use crate::error::RuntimeError;

type SagaStepFuture = BoxFuture<'static, Result<(), RuntimeError>>;

/// Failure of one saga run.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SagaError {
    /// A step failed and every completed step compensated cleanly.
    StepFailed {
        /// Name of the failed step.
        step: &'static str,
        /// Failure reported by the step.
        source: RuntimeError,
    },
    /// A step exceeded its configured timeout.
    StepTimedOut {
        /// Name of the timed-out step.
        step: &'static str,
    },
    /// A compensation failed while unwinding after a step failure.
    CompensationFailed {
        /// Name of the step whose compensation failed.
        step: &'static str,
        /// Failure reported by the compensation.
        source: RuntimeError,
    },
}

impl core::fmt::Display for SagaError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::StepFailed { step, .. } => write!(f, "saga step failed: {step}"),
            Self::StepTimedOut { step } => write!(f, "saga step timed out: {step}"),
            Self::CompensationFailed { step, .. } => {
                write!(f, "saga compensation failed: {step}")
            }
        }
    }
}

impl core::error::Error for SagaError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::StepFailed { source, .. } | Self::CompensationFailed { source, .. } => {
                Some(source)
            }
            Self::StepTimedOut { .. } => None,
        }
    }
}

/// One saga step with an optional compensation and timeout.
pub struct SagaStep {
    name: &'static str,
    execute: Arc<dyn Fn() -> SagaStepFuture + Send + Sync>,
    compensate: Option<Arc<dyn Fn() -> SagaStepFuture + Send + Sync>>,
    timeout: Option<Duration>,
}

impl SagaStep {
    /// Creates a step named `name` running `execute`.
    pub fn new(
        name: &'static str,
        execute: impl Fn() -> SagaStepFuture + Send + Sync + 'static,
    ) -> Self {
        Self { name, execute: Arc::new(execute), compensate: None, timeout: None }
    }

    /// Adds the compensation run when a later step fails.
    #[must_use]
    pub fn compensating(
        mut self,
        compensate: impl Fn() -> SagaStepFuture + Send + Sync + 'static,
    ) -> Self {
        self.compensate = Some(Arc::new(compensate));
        self
    }

    /// Bounds the step execution by `timeout`.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Returns the step name.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.name
    }
}

impl core::fmt::Debug for SagaStep {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SagaStep")
            .field("name", &self.name)
            .field("has_compensation", &self.compensate.is_some())
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

/// An ordered compensating workflow.
#[derive(Debug, Default)]
pub struct Saga {
    steps: Vec<SagaStep>,
}

impl Saga {
    /// Creates an empty saga.
    #[must_use]
    pub const fn new() -> Self {
        Self { steps: Vec::new() }
    }

    /// Appends `step` to the saga.
    #[must_use]
    pub fn step(mut self, step: SagaStep) -> Self {
        self.steps.push(step);
        self
    }

    /// Runs the steps in order, unwinding compensations on failure.
    ///
    /// # Errors
    ///
    /// Returns [`SagaError::StepFailed`] or [`SagaError::StepTimedOut`]
    /// after compensating completed steps, or
    /// [`SagaError::CompensationFailed`] when an unwind itself fails.
    pub async fn run(&self) -> Result<(), SagaError> {
        let mut completed: Vec<&SagaStep> = Vec::new();
        for step in &self.steps {
            let outcome = match step.timeout {
                Some(limit) => poll_step_within(step, limit),
                None => match (step.execute)().await {
                    Ok(()) => Ok(()),
                    Err(source) => Err(SagaError::StepFailed { step: step.name, source }),
                },
            };
            match outcome {
                Ok(()) => completed.push(step),
                Err(original) => {
                    let mut compensation_failure: Option<SagaError> = None;
                    for done in completed.iter().rev() {
                        if let Some(compensate) = &done.compensate {
                            if let Err(source) = compensate().await {
                                if compensation_failure.is_none() {
                                    compensation_failure =
                                        Some(SagaError::CompensationFailed { step: done.name, source });
                                }
                            }
                        }
                    }
                    return Err(compensation_failure.unwrap_or(original));
                }
            }
        }
        Ok(())
    }
}

/// Polls one step future until it completes or `limit` elapses.
///
/// Executor-neutral on purpose (this crate carries no runtime
/// dependency): the future is polled directly and the deadline is
/// wall-clock. Limitation: a step that needs progress from spawned
/// executor tasks may not obtain it while polling blocks the current
/// thread between polls; on expiry the future is simply dropped
/// (cooperative cancellation, no forced teardown).
fn poll_step_within(step: &SagaStep, limit: Duration) -> Result<(), SagaError> {
    use core::task::{Context, Poll, Waker};

    let mut future = (step.execute)();
    let waker = Waker::noop();
    let mut context = Context::from_waker(waker);
    let deadline = std::time::Instant::now() + limit;
    loop {
        match future.as_mut().poll(&mut context) {
            Poll::Ready(Ok(())) => return Ok(()),
            Poll::Ready(Err(source)) => {
                return Err(SagaError::StepFailed { step: step.name, source });
            }
            Poll::Pending => {
                if std::time::Instant::now() >= deadline {
                    return Err(SagaError::StepTimedOut { step: step.name });
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use orion_contracts::BoxFuture;

    use super::{Saga, SagaError, SagaStep};
    use crate::error::RuntimeError;

    type Log = Arc<Mutex<Vec<&'static str>>>;

    fn record(log: &Log, entry: &'static str) -> BoxFuture<'static, Result<(), RuntimeError>> {
        let log = Arc::clone(log);
        Box::pin(async move {
            match log.lock() {
                Ok(mut entries) => entries.push(entry),
                Err(poisoned) => poisoned.into_inner().push(entry),
            }
            Ok(())
        })
    }

    #[tokio::test]
    async fn success_runs_steps_in_order_without_compensations() {
        let log: Log = Arc::new(Mutex::new(Vec::new()));
        let saga = Saga::new()
            .step(SagaStep::new("a", {
                let log = Arc::clone(&log);
                move || record(&log, "a")
            }))
            .step(SagaStep::new("b", {
                let log = Arc::clone(&log);
                move || record(&log, "b")
            }));
        saga.run().await.expect("saga succeeds");
        assert_eq!(*log.lock().expect("log lock"), vec!["a", "b"]);
    }

    #[tokio::test]
    async fn failure_compensates_completed_steps_in_reverse() {
        let log: Log = Arc::new(Mutex::new(Vec::new()));
        let saga = Saga::new()
            .step(
                SagaStep::new("a", {
                    let log = Arc::clone(&log);
                    move || record(&log, "a")
                })
                .compensating({
                    let log = Arc::clone(&log);
                    move || record(&log, "undo-a")
                }),
            )
            .step(
                SagaStep::new("b", {
                    let log = Arc::clone(&log);
                    move || record(&log, "b")
                })
                .compensating({
                    let log = Arc::clone(&log);
                    move || record(&log, "undo-b")
                }),
            )
            .step(SagaStep::new("c", || Box::pin(async { Err(RuntimeError::PluginFatal) })));
        let error = saga.run().await.expect_err("third step fails");
        assert!(matches!(error, SagaError::StepFailed { step: "c", .. }), "original failure surfaced: {error:?}");
        assert_eq!(
            *log.lock().expect("log lock"),
            vec!["a", "b", "undo-b", "undo-a"],
            "compensations unwind in reverse completion order"
        );
    }

    #[tokio::test]
    async fn compensation_failure_replaces_the_original_error() {
        let saga = Saga::new()
            .step(
                SagaStep::new("a", || Box::pin(async { Ok(()) }))
                    .compensating(|| Box::pin(async { Err(RuntimeError::QueueFull) })),
            )
            .step(SagaStep::new("b", || Box::pin(async { Err(RuntimeError::PluginFatal) })));
        let error = saga.run().await.expect_err("compensation fails");
        match error {
            SagaError::CompensationFailed { step, source } => {
                assert_eq!(step, "a", "failing compensation is named");
                assert_eq!(source, RuntimeError::QueueFull, "compensation source kept");
            }
            other => panic!("expected CompensationFailed, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn compensation_failure_still_unwinds_the_remaining_steps() {
        let log: Log = Arc::new(Mutex::new(Vec::new()));
        let saga = Saga::new()
            .step(
                SagaStep::new("a", {
                    let log = Arc::clone(&log);
                    move || record(&log, "a")
                })
                .compensating({
                    let log = Arc::clone(&log);
                    move || record(&log, "undo-a")
                }),
            )
            .step(
                SagaStep::new("b", {
                    let log = Arc::clone(&log);
                    move || record(&log, "b")
                })
                .compensating(|| Box::pin(async { Err(RuntimeError::QueueFull) })),
            )
            .step(SagaStep::new("c", || Box::pin(async { Err(RuntimeError::PluginFatal) })));
        let error = saga.run().await.expect_err("compensation of b fails");
        assert!(
            matches!(error, SagaError::CompensationFailed { step: "b", .. }),
            "first compensation failure surfaced: {error:?}"
        );
        assert_eq!(
            *log.lock().expect("log lock"),
            vec!["a", "b", "undo-a"],
            "later compensations still run after one fails"
        );
    }

    #[tokio::test]
    async fn step_timeout_unwinds_as_timed_out() {
        let saga = Saga::new().step(
            SagaStep::new("slow", || {
                Box::pin(async {
                    tokio::time::sleep(Duration::from_secs(60)).await;
                    Ok(())
                })
            })
            .with_timeout(Duration::from_millis(10)),
        );
        let error = saga.run().await.expect_err("step times out");
        assert!(
            matches!(error, SagaError::StepTimedOut { step: "slow" }),
            "timeout surfaced: {error:?}"
        );
    }
}
