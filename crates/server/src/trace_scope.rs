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
    static AMBIENT_LOG_FIELDS: Vec<(String, String)>;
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

/// Runs `fut` with ambient structured log `fields` bound to the current task.
///
/// [`crate::AppLogger`] appends these fields to every record emitted inside
/// the scope (explicit per-call fields win on duplicate names), so helpers
/// deep in a call stack can attach correlation data without threading a
/// logger clone. Nested scopes replace the outer field set for their
/// duration. This is the context-logger mechanism without a context bag:
/// the fields live in a task-local owned by this module. As with every
/// task-local, fields do not propagate into tasks spawned inside the scope.
pub async fn with_ambient_log_fields<F: Future>(
    fields: Vec<(String, String)>,
    fut: F,
) -> F::Output {
    AMBIENT_LOG_FIELDS.scope(fields, fut).await
}

/// Returns a snapshot of the ambient log fields bound to the current task.
#[must_use]
pub fn current_ambient_log_fields() -> Vec<(String, String)> {
    AMBIENT_LOG_FIELDS.try_with(Clone::clone).unwrap_or_default()
}

/// Returns the ambient `request_id` bound to the current task, if any.
#[must_use]
pub fn current_ambient_request_id() -> Option<String> {
    AMBIENT_TRACE
        .try_with(|ambient| ambient.request_id.clone())
        .ok()
        .flatten()
}
