//! Registry dispatch adapters (invoker and outbound transport).

use std::sync::Arc;

use orion_contracts::{
    BoxFuture, CallContext, DomainError, OperationCall, OperationInvoker, OperationOutput,
    OutboundGrpcPort,
};

use crate::status::GrpcStatus;

use super::TypedGrpcRegistry;

pub(super) fn dispatch_operation(
    registry: &TypedGrpcRegistry,
    ctx: &CallContext,
    call: &OperationCall,
) -> Result<OperationOutput, DomainError> {
    if ctx.cancellation().is_cancelled() {
        return Err(DomainError::from(GrpcStatus::Cancelled));
    }
    let trimmed = call.operation.strip_prefix('/').unwrap_or(&call.operation);
    let Some((service, method)) = trimmed.split_once('/') else {
        return Err(DomainError::from(GrpcStatus::InvalidArgument));
    };
    if service.is_empty() || method.is_empty() {
        return Err(DomainError::from(GrpcStatus::InvalidArgument));
    }
    // Budget enforcement and resilience recording live in
    // `TypedGrpcRegistry::handle`, the single recording point for both the
    // invoker and in-process transport paths.
    let mut metadata = call.metadata.clone();
    let result = registry.handle(service, method, &call.payload, &mut metadata);
    match result {
        Ok(payload) => Ok(OperationOutput { status: 200, payload, metadata }),
        Err(status) => Err(DomainError::from(status)),
    }
}


/// [`OperationInvoker`] adapter serving a registry through facade composition.
#[derive(Debug, Clone)]
pub struct GrpcServiceInvoker {
    registry: Arc<TypedGrpcRegistry>,
}

impl GrpcServiceInvoker {
    /// Creates an invoker backed by `registry`.
    #[must_use]
    pub fn new(registry: Arc<TypedGrpcRegistry>) -> Self {
        Self { registry }
    }
}

impl OperationInvoker for GrpcServiceInvoker {
    fn invoke<'a>(
        &'a self,
        ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move { dispatch_operation(&self.registry, ctx, &call) })
    }
}

/// [`OutboundGrpcPort`] adapter dispatching into a registry in-process.
#[derive(Debug, Clone)]
pub struct RegistryTransport {
    registry: Arc<TypedGrpcRegistry>,
}

impl RegistryTransport {
    /// Creates a transport backed by `registry`.
    #[must_use]
    pub fn new(registry: Arc<TypedGrpcRegistry>) -> Self {
        Self { registry }
    }
}

impl OutboundGrpcPort for RegistryTransport {
    fn invoke_unary<'a>(
        &'a self,
        ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move { dispatch_operation(&self.registry, ctx, &call) })
    }
}
