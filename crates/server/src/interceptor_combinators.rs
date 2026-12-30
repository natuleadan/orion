//! Conditional exclusion wrapper for [`crate::interceptor::InvocationInterceptor`].

use std::collections::BTreeMap;
use std::sync::Arc;

use orion_contracts::ports::BoxFuture;
use orion_contracts::{CallContext, DomainError, OperationCall, OperationOutput};

use crate::interceptor::{InterceptDecision, InvocationInterceptor};

/// Whether an [`ExceptInterceptor`] applies or bypasses its inner interceptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum InterceptScope {
    /// Run the inner interceptor.
    Apply,
    /// Skip both `before` and `after` of the inner interceptor.
    Bypass,
}

/// Wraps an [`InvocationInterceptor`] with a predicate that bypasses selected operations.
pub struct ExceptInterceptor<P>
where
    P: Fn(&CallContext, &OperationCall, &BTreeMap<String, String>) -> InterceptScope + Send + Sync,
{
    inner: Arc<dyn InvocationInterceptor>,
    predicate: P,
}

impl<P> std::fmt::Debug for ExceptInterceptor<P>
where
    P: Fn(&CallContext, &OperationCall, &BTreeMap<String, String>) -> InterceptScope + Send + Sync,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExceptInterceptor").finish_non_exhaustive()
    }
}

impl<P> ExceptInterceptor<P>
where
    P: Fn(&CallContext, &OperationCall, &BTreeMap<String, String>) -> InterceptScope + Send + Sync,
{
    /// Creates an exclusion wrapper around `inner`.
    #[must_use]
    pub fn new(inner: Arc<dyn InvocationInterceptor>, predicate: P) -> Self {
        Self { inner, predicate }
    }
}

impl<P> InvocationInterceptor for ExceptInterceptor<P>
where
    P: Fn(&CallContext, &OperationCall, &BTreeMap<String, String>) -> InterceptScope + Send + Sync,
{
    fn before<'a>(
        &'a self,
        ctx: &'a CallContext,
        call: &'a OperationCall,
        headers: &'a BTreeMap<String, String>,
    ) -> BoxFuture<'a, Result<InterceptDecision, DomainError>> {
        match (self.predicate)(ctx, call, headers) {
            InterceptScope::Bypass => Box::pin(async { Ok(InterceptDecision::Continue) }),
            InterceptScope::Apply => self.inner.before(ctx, call, headers),
        }
    }

    fn after<'a>(
        &'a self,
        ctx: &'a CallContext,
        call: &'a OperationCall,
        headers: &'a BTreeMap<String, String>,
        outcome: &'a mut Result<OperationOutput, DomainError>,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        match (self.predicate)(ctx, call, headers) {
            InterceptScope::Bypass => Box::pin(async { Ok(()) }),
            InterceptScope::Apply => self.inner.after(ctx, call, headers, outcome),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ExceptInterceptor, InterceptScope};
    use crate::interceptor::{InterceptDecision, InvocationInterceptor};
    use orion_contracts::ports::BoxFuture;
    use orion_contracts::{
        CallContext, CancellationToken, CorrelationId, DomainError, OperationCall,
        OperationOutput, ProjectionRole, ReadConsistency, TenantScope, Uuid,
    };
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingInterceptor(Arc<AtomicUsize>);
    impl InvocationInterceptor for CountingInterceptor {
        fn before<'a>(
            &'a self,
            _ctx: &'a CallContext,
            _call: &'a OperationCall,
            _headers: &'a BTreeMap<String, String>,
        ) -> BoxFuture<'a, Result<InterceptDecision, DomainError>> {
            let c = Arc::clone(&self.0);
            Box::pin(async move {
                c.fetch_add(1, Ordering::Relaxed);
                Ok(InterceptDecision::Continue)
            })
        }
        fn after<'a>(
            &'a self,
            _ctx: &'a CallContext,
            _call: &'a OperationCall,
            _headers: &'a BTreeMap<String, String>,
            _outcome: &'a mut Result<OperationOutput, DomainError>,
        ) -> BoxFuture<'a, Result<(), DomainError>> {
            let c = Arc::clone(&self.0);
            Box::pin(async move {
                c.fetch_add(1, Ordering::Relaxed);
                Ok(())
            })
        }
    }

    #[test]
    fn except_interceptor_bypasses_selected_operations_and_applies_others() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
        rt.block_on(async {
            let hits = Arc::new(AtomicUsize::new(0));
            let wrapped = ExceptInterceptor::new(
                Arc::new(CountingInterceptor(Arc::clone(&hits))),
                |_ctx, call, _hdrs| {
                    if call.operation == "GET /healthz" {
                        InterceptScope::Bypass
                    } else {
                        InterceptScope::Apply
                    }
                },
            );
            let ctx = CallContext::new(
                TenantScope::Global,
                CorrelationId::new(Uuid::from_bytes([1; 16])),
                CancellationToken::new(),
                ReadConsistency::Primary,
                ProjectionRole::Public,
            );
            let hdrs = BTreeMap::new();
            let skip = OperationCall { operation: String::from("GET /healthz"), payload: Vec::new(), metadata: BTreeMap::new() };
            let mut out = Ok(OperationOutput { status: 200, payload: Vec::new(), metadata: BTreeMap::new() });
            let _ = wrapped.before(&ctx, &skip, &hdrs).await.expect("skip before");
            wrapped.after(&ctx, &skip, &hdrs, &mut out).await.expect("skip after");
            assert_eq!(hits.load(Ordering::Relaxed), 0);

            let run = OperationCall { operation: String::from("GET /orders"), payload: Vec::new(), metadata: BTreeMap::new() };
            let _ = wrapped.before(&ctx, &run, &hdrs).await.expect("run before");
            wrapped.after(&ctx, &run, &hdrs, &mut out).await.expect("run after");
            assert_eq!(hits.load(Ordering::Relaxed), 2);
        });
    }
}
