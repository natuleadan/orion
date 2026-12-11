//! Closure adapters building [`InvocationInterceptor`]s from plain functions.
//!
//! The inbound-only adapter matches the existing inbound-only form; the
//! pair adapter wires one inbound and one outbound closure into a
//! single interceptor, so timing or transforming logic that needs
//! both sides of the handler call composes without a named type.
//! Closures that need per-call state share it through their own
//! `Arc` captures, exactly as a named interceptor would.

use std::collections::BTreeMap;
use std::sync::Arc;

use orion_contracts::{BoxFuture, CallContext, DomainError, OperationCall, OperationOutput};

use super::{InvocationInterceptor, InterceptDecision};

/// Builds a [`InvocationInterceptor`] from a `before` closure (the inbound-only adapter).
pub fn intercept_fn<F>(before: F) -> Arc<dyn InvocationInterceptor>
where
    F: Fn(
            &CallContext,
            &OperationCall,
            &BTreeMap<String, String>,
        ) -> Result<InterceptDecision, DomainError>
        + Send
        + Sync
        + 'static,
{
    Arc::new(ClosureInterceptor { before: Arc::new(before) })
}

/// Builds a [`InvocationInterceptor`] from an inbound and an outbound closure.
///
/// `before` runs on the way in and may short-circuit; `after` runs
/// on the way out over the mutable outcome and may transform it.
/// A failure in either closure propagates as that phase's error.
pub fn intercept_both_fn<B, A>(before: B, after: A) -> Arc<dyn InvocationInterceptor>
where
    B: Fn(
            &CallContext,
            &OperationCall,
            &BTreeMap<String, String>,
        ) -> Result<InterceptDecision, DomainError>
        + Send
        + Sync
        + 'static,
    A: Fn(
            &CallContext,
            &OperationCall,
            &BTreeMap<String, String>,
            &mut Result<OperationOutput, DomainError>,
        ) -> Result<(), DomainError>
        + Send
        + Sync
        + 'static,
{
    Arc::new(BothClosureInterceptor { before: Arc::new(before), after: Arc::new(after) })
}

struct ClosureInterceptor<F>
where
    F: Fn(
            &CallContext,
            &OperationCall,
            &BTreeMap<String, String>,
        ) -> Result<InterceptDecision, DomainError>
        + Send
        + Sync,
{
    before: Arc<F>,
}

impl<F> InvocationInterceptor for ClosureInterceptor<F>
where
    F: Fn(
            &CallContext,
            &OperationCall,
            &BTreeMap<String, String>,
        ) -> Result<InterceptDecision, DomainError>
        + Send
        + Sync,
{
    fn before<'a>(
        &'a self,
        ctx: &'a CallContext,
        call: &'a OperationCall,
        headers: &'a BTreeMap<String, String>,
    ) -> BoxFuture<'a, Result<InterceptDecision, DomainError>> {
        Box::pin(async move { (self.before)(ctx, call, headers) })
    }
}

struct BothClosureInterceptor<B, A>
where
    B: Fn(
            &CallContext,
            &OperationCall,
            &BTreeMap<String, String>,
        ) -> Result<InterceptDecision, DomainError>
        + Send
        + Sync,
    A: Fn(
            &CallContext,
            &OperationCall,
            &BTreeMap<String, String>,
            &mut Result<OperationOutput, DomainError>,
        ) -> Result<(), DomainError>
        + Send
        + Sync,
{
    before: Arc<B>,
    after: Arc<A>,
}

impl<B, A> InvocationInterceptor for BothClosureInterceptor<B, A>
where
    B: Fn(
            &CallContext,
            &OperationCall,
            &BTreeMap<String, String>,
        ) -> Result<InterceptDecision, DomainError>
        + Send
        + Sync,
    A: Fn(
            &CallContext,
            &OperationCall,
            &BTreeMap<String, String>,
            &mut Result<OperationOutput, DomainError>,
        ) -> Result<(), DomainError>
        + Send
        + Sync,
{
    fn before<'a>(
        &'a self,
        ctx: &'a CallContext,
        call: &'a OperationCall,
        headers: &'a BTreeMap<String, String>,
    ) -> BoxFuture<'a, Result<InterceptDecision, DomainError>> {
        Box::pin(async move { (self.before)(ctx, call, headers) })
    }

    fn after<'a>(
        &'a self,
        ctx: &'a CallContext,
        call: &'a OperationCall,
        headers: &'a BTreeMap<String, String>,
        outcome: &'a mut Result<OperationOutput, DomainError>,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move { (self.after)(ctx, call, headers, outcome) })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    use orion_contracts::{
        CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind, OperationCall,
        OperationOutput, ProjectionRole, ReadConsistency, TenantScope, Uuid,
    };

    use super::intercept_both_fn;
    use crate::interceptor::{InterceptDecision, run_after_chain, run_before_chain};

    fn context() -> CallContext {
        CallContext::new(
            TenantScope::Global,
            CorrelationId::new(Uuid::from_bytes([7; 16])),
            CancellationToken::new(),
            ReadConsistency::Primary,
            ProjectionRole::Authenticated,
        )
    }

    fn call() -> OperationCall {
        OperationCall {
            operation: String::from("orders.create"),
            payload: Vec::new(),
            metadata: BTreeMap::new(),
        }
    }

    fn output(status: u16) -> OperationOutput {
        OperationOutput { status, payload: Vec::new(), metadata: BTreeMap::new() }
    }

    #[tokio::test]
    async fn both_closures_run_around_the_outcome_and_transform_it() {
        let trace = Arc::new(Mutex::new(Vec::new()));
        let inbound = Arc::clone(&trace);
        let outbound = Arc::clone(&trace);
        let pair = intercept_both_fn(
            move |_ctx, _call, _headers| {
                inbound.lock().expect("trace lock").push(String::from("in"));
                Ok(InterceptDecision::Continue)
            },
            move |_ctx, _call, _headers, outcome| {
                outbound.lock().expect("trace lock").push(String::from("out"));
                if let Ok(output) = outcome {
                    output.status = 201;
                    output.payload = b"transformed".to_vec();
                }
                Ok(())
            },
        );
        let chain = vec![pair];
        let ctx = context();
        let request = call();
        let headers = BTreeMap::new();
        let before = run_before_chain(&chain, &ctx, &request, &headers).await;
        assert_eq!(before.entered, 1, "pair interceptor entered on the way in");
        let mut outcome = Ok(output(200));
        run_after_chain(&chain, before.entered, &ctx, &request, &headers, &mut outcome).await;
        let transformed = outcome.expect("outcome stays successful");
        assert_eq!(transformed.status, 201, "outbound closure transformed the status");
        assert_eq!(transformed.payload, b"transformed", "outbound closure transformed the payload");
        assert_eq!(
            trace.lock().expect("trace lock").as_slice(),
            ["in", "out"],
            "one interceptor ran both phases around the outcome"
        );
    }

    #[tokio::test]
    async fn short_circuit_still_unwinds_through_the_after_closure() {
        let trace = Arc::new(Mutex::new(Vec::new()));
        let outbound = Arc::clone(&trace);
        let pair = intercept_both_fn(
            |_ctx, _call, _headers| Ok(InterceptDecision::ShortCircuit(output(299))),
            move |_ctx, _call, _headers, outcome| {
                outbound.lock().expect("trace lock").push(String::from("after-short"));
                if let Ok(output) = outcome {
                    output.payload = b"cached".to_vec();
                }
                Ok(())
            },
        );
        let chain = vec![pair];
        let ctx = context();
        let request = call();
        let headers = BTreeMap::new();
        let before = run_before_chain(&chain, &ctx, &request, &headers).await;
        assert_eq!(before.entered, 1, "short-circuiting pair is entered");
        let mut outcome = Ok(before.short_circuit.expect("short-circuit output"));
        run_after_chain(&chain, before.entered, &ctx, &request, &headers, &mut outcome).await;
        let transformed = outcome.expect("short-circuit outcome survives the unwind");
        assert_eq!(transformed.payload, b"cached", "after closure transformed the short-circuit");
        assert_eq!(
            trace.lock().expect("trace lock").as_slice(),
            ["after-short"],
            "after closure ran for the entered short-circuit"
        );
    }

    #[tokio::test]
    async fn after_closure_failure_replaces_the_outcome() {
        let pair = intercept_both_fn(
            |_ctx, _call, _headers| Ok(InterceptDecision::Continue),
            |_ctx, _call, _headers, _outcome| {
                Err(DomainError::new(ErrorKind::Internal, "AFTER_FAIL", "after failed"))
            },
        );
        let chain = vec![pair];
        let ctx = context();
        let request = call();
        let headers = BTreeMap::new();
        let before = run_before_chain(&chain, &ctx, &request, &headers).await;
        let mut outcome = Ok(output(200));
        run_after_chain(&chain, before.entered, &ctx, &request, &headers, &mut outcome).await;
        assert_eq!(
            outcome.expect_err("after failure replaces outcome").code(),
            "AFTER_FAIL",
            "outbound closure error became the outcome"
        );
    }
}
