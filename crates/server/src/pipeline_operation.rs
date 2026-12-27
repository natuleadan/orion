//! Operation invocation through the canonical multi-stage pipeline.

use std::collections::BTreeMap;

use orion_contracts::{CallContext, DomainError, ErrorKind, OperationCall, OperationInvoker, OperationOutput};

/// Executes an [`OperationInvoker`] with cancellation and direct dispatch.
///
/// # Errors
///
/// Returns [`DomainError`] if cancellation or operation execution fails.
#[cfg(not(feature = "resilience"))]
pub async fn invoke_operation_pipeline(
    ctx: &CallContext,
    invoker: &dyn OperationInvoker,
    call: OperationCall,
) -> Result<OperationOutput, DomainError> {
    if ctx.cancellation().is_cancelled() {
        return Err(DomainError::new(ErrorKind::Unavailable, "OP_CANCELLED", "operation context cancelled before dispatch"));
    }
    invoker.invoke(ctx, call).await
}

/// Executes an [`OperationInvoker`] through the canonical multi-stage pipeline.
///
/// # Errors
///
/// Returns [`DomainError`] if cancellation, pre-flight, or operation execution fails.
#[cfg(feature = "resilience")]
pub async fn invoke_operation_pipeline(
    ctx: &CallContext,
    invoker: &dyn OperationInvoker,
    call: OperationCall,
) -> Result<OperationOutput, DomainError> {
    if ctx.cancellation().is_cancelled() {
        return Err(DomainError::new(ErrorKind::Unavailable, "OP_CANCELLED", "operation context cancelled before dispatch"));
    }
    let headers = BTreeMap::new();
    let request =
        crate::pipeline::PipelineRequest::new(ctx, &call, invoker, &headers, "POST", "/");
    crate::pipeline::Pipeline::new().invoke(request).await
}

