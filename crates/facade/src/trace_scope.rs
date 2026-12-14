//! Task-local ambient trace correlation for structured application logs.
//!
//! Consumers can bind a [`TraceContext`] and optional `request_id` to
//! an async scope with [`with_ambient_trace`] so [`crate::AppLogger`]
//! emits correlated `trace_id`, `span_id`, and `request_id` fields
//! without threading logger clones through every helper.

use core::future::Future;

use orion_contracts::TraceContext;

#[derive(Clone, Debug)]
struct AmbientTrace {
    trace: TraceContext,
    request_id: Option<String>,
}

tokio::task_local! {
    static AMBIENT_TRACE: AmbientTrace;
}

/// Runs `fut` with `trace` and optional `request_id` bound to the current task.
pub async fn with_ambient_trace<F: Future>(
    trace: TraceContext,
    request_id: Option<String>,
    fut: F,
) -> F::Output {
    AMBIENT_TRACE.scope(AmbientTrace { trace, request_id }, fut).await
}

/// Returns the ambient [`TraceContext`] bound to the current task, if any.
#[must_use]
pub fn current_ambient_trace() -> Option<TraceContext> {
    AMBIENT_TRACE.try_with(|ambient| ambient.trace).ok()
}

/// Returns the ambient `request_id` bound to the current task, if any.
#[must_use]
pub fn current_ambient_request_id() -> Option<String> {
    AMBIENT_TRACE
        .try_with(|ambient| ambient.request_id.clone())
        .ok()
        .flatten()
}
