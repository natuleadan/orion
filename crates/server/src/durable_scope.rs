//! Validated durable-scope group identifier and opt-in per-request strategy.

use std::any::Any;
use std::collections::BTreeMap;
use std::sync::Arc;

use orion_contracts::{CallContext, DomainError, ErrorKind};

/// Maximum number of distinct durable scope groups retained concurrently.
pub const MAX_DURABLE_SCOPES: usize = 256;

/// Opaque identifier naming a shared durable scope group across requests.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DurableScopeId(String);

impl DurableScopeId {
    /// Creates a validated durable scope group identifier (1..=128 non-control characters).
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`InvalidInput`) when `id` is empty, oversized,
    /// or contains control characters.
    pub fn new(id: impl Into<String>) -> Result<Self, DomainError> {
        let raw = id.into();
        if raw.is_empty()
            || raw.len() > 128
            || raw.bytes().any(|byte| byte.is_ascii_control())
        {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "DURABLE_SCOPE_INVALID",
                "durable scope id must be 1..=128 non-control characters",
            ));
        }
        Ok(Self(raw))
    }

    /// Returns the raw scope identifier string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Resolved durable scope identifier plus optional typed payload attached to a request context.
#[derive(Clone)]
pub struct DurableScopeAttachment {
    id: DurableScopeId,
    payload: Option<Arc<dyn Any + Send + Sync>>,
}

impl std::fmt::Debug for DurableScopeAttachment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DurableScopeAttachment")
            .field("id", &self.id)
            .field("has_payload", &self.payload.is_some())
            .finish()
    }
}

impl DurableScopeAttachment {
    /// Creates an attachment carrying only a validated [`DurableScopeId`].
    #[must_use]
    pub const fn new(id: DurableScopeId) -> Self {
        Self { id, payload: None }
    }

    /// Creates an attachment carrying a [`DurableScopeId`] and a typed shared payload.
    #[must_use]
    pub fn with_payload<T: Any + Send + Sync + 'static>(id: DurableScopeId, payload: T) -> Self {
        Self { id, payload: Some(Arc::new(payload)) }
    }

    /// Returns the resolved durable scope identifier.
    #[must_use]
    pub const fn id(&self) -> &DurableScopeId {
        &self.id
    }

    /// Downcasts the attached typed payload to `&T` when present and matching `T`.
    #[must_use]
    pub fn payload<T: Any + Send + Sync + 'static>(&self) -> Option<&T> {
        self.payload.as_deref().and_then(|value| value.downcast_ref::<T>())
    }
}

/// Opt-in strategy resolving a [`DurableScopeAttachment`] automatically during pipeline entry.
pub trait DurableScopeStrategy: Send + Sync {
    /// Resolves `(DurableScopeId, optional payload)` from the incoming request metadata.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] to reject the request before downstream dispatch.
    fn resolve(
        &self,
        ctx: &CallContext,
        method: &str,
        path: &str,
        headers: &BTreeMap<String, String>,
    ) -> Result<Option<DurableScopeAttachment>, DomainError>;
}

/// Returns the [`DurableScopeAttachment`] attached to `ctx`, if resolved by a strategy.
#[must_use]
pub fn active_durable_scope(ctx: &CallContext) -> Option<Arc<DurableScopeAttachment>> {
    ctx.extension_state::<crate::state::DispatchExtensions>()
        .and_then(|ext| ext.durable_scope.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipeline::{Pipeline, PipelineRequest};
    use crate::scoped_providers::ScopedProviderRegistry;
    use orion_contracts::{CancellationToken, CorrelationId, OperationOutput, ProjectionRole, ReadConsistency, TenantScope, Uuid};

    struct HeaderTenantStrategy;
    impl DurableScopeStrategy for HeaderTenantStrategy {
        fn resolve(
            &self,
            _ctx: &CallContext,
            _method: &str,
            _path: &str,
            headers: &BTreeMap<String, String>,
        ) -> Result<Option<DurableScopeAttachment>, DomainError> {
            let Some(tenant) = headers.get("x-tenant") else { return Ok(None); };
            let id = DurableScopeId::new(tenant)?;
            Ok(Some(DurableScopeAttachment::with_payload(id, format!("payload:{tenant}"))))
        }
    }

    #[test]
    fn durable_scope_strategy_attaches_typed_payload_in_pipeline() {
        use orion_contracts::{OperationCall, OperationInvoker};
        use orion_contracts::ports::BoxFuture;

        #[derive(Debug)]
        struct DurableEcho(Arc<ScopedProviderRegistry>);
        impl OperationInvoker for DurableEcho {
            fn invoke<'a>(&'a self, ctx: &'a CallContext, _call: OperationCall) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
                let reg = Arc::clone(&self.0);
                Box::pin(async move {
                    let val = reg.get_active_durable::<String>(ctx)?.expect("present");
                    Ok(OperationOutput { status: 200, payload: val.as_bytes().to_vec(), metadata: BTreeMap::new() })
                })
            }
        }

        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
        rt.block_on(async {
            let registry = ScopedProviderRegistry::new();
            registry.register::<String>(|ctx| {
                let attached = active_durable_scope(ctx).expect("active durable scope");
                Arc::new(attached.payload::<String>().cloned().expect("typed payload"))
            }).expect("register durable factory");
            let registry = Arc::new(registry);
            let mut pipeline = Pipeline::new()
                .with_request_scope(Arc::clone(&registry))
                .with_durable_scope_strategy(Arc::new(HeaderTenantStrategy));
            let ctx = CallContext::new(
                TenantScope::Global,
                CorrelationId::new(Uuid::from_bytes([7; 16])),
                CancellationToken::new(),
                ReadConsistency::Primary,
                ProjectionRole::Public,
            );
            let mut headers = BTreeMap::new();
            headers.insert(String::from("x-tenant"), String::from("acme"));
            let call = OperationCall { operation: String::from("GET /work"), payload: Vec::new(), metadata: BTreeMap::new() };
            let invoker = DurableEcho(Arc::clone(&registry));
            let req = PipelineRequest::new(&ctx, &call, &invoker, &headers, "GET", "/work");
            let out = pipeline.invoke(req).await.expect("invoke ok");
            assert_eq!(out.payload, b"payload:acme");
        });
    }
}
