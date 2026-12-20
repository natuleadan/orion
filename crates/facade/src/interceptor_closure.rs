//! Closure adapters building [`InvocationInterceptor`]s from plain functions.
//!
//! The inbound-only adapter matches the existing inbound-only form; the
//! pair adapter wires one inbound and one outbound closure into a
//! single interceptor, so timing or transforming logic that needs
//! both sides of the handler call composes without a named type.
//! Closures that need per-call state share it through their own
//! `Arc` captures, exactly as a named interceptor would.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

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

/// Builds a [`InvocationInterceptor`] passing typed per-call state `S` from `before` to `after`.
///
/// State is correlated by [`orion_contracts::CorrelationId`] in a stack so nested or
/// concurrent dispatches receive their matching state without leaks.
pub fn intercept_around_fn<S, B, A>(before: B, after: A) -> Arc<dyn InvocationInterceptor>
where
    S: Send + 'static,
    B: Fn(
            &CallContext,
            &OperationCall,
            &BTreeMap<String, String>,
        ) -> Result<(InterceptDecision, S), DomainError>
        + Send
        + Sync
        + 'static,
    A: Fn(
            &CallContext,
            &OperationCall,
            &BTreeMap<String, String>,
            Option<S>,
            &mut Result<OperationOutput, DomainError>,
        ) -> Result<(), DomainError>
        + Send
        + Sync
        + 'static,
{
    Arc::new(AroundClosureInterceptor {
        before: Arc::new(before),
        after: Arc::new(after),
        states: Mutex::new(BTreeMap::new()),
    })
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

const MAX_AROUND_STATES: usize = 1_024;

struct AroundClosureInterceptor<S, B, A> {
    before: Arc<B>,
    after: Arc<A>,
    states: Mutex<BTreeMap<[u8; 16], Vec<S>>>,
}

impl<S, B, A> InvocationInterceptor for AroundClosureInterceptor<S, B, A>
where
    S: Send + 'static,
    B: Fn(
            &CallContext,
            &OperationCall,
            &BTreeMap<String, String>,
        ) -> Result<(InterceptDecision, S), DomainError>
        + Send
        + Sync,
    A: Fn(
            &CallContext,
            &OperationCall,
            &BTreeMap<String, String>,
            Option<S>,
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
        Box::pin(async move {
            let (decision, state) = (self.before)(ctx, call, headers)?;
            let key = *ctx.correlation_id().get().as_bytes();
            if let Ok(mut map) = self.states.lock() {
                if map.len() >= MAX_AROUND_STATES && !map.contains_key(&key) {
                    let _ = map.pop_first();
                }
                map.entry(key).or_default().push(state);
            }
            Ok(decision)
        })
    }

    fn after<'a>(
        &'a self,
        ctx: &'a CallContext,
        call: &'a OperationCall,
        headers: &'a BTreeMap<String, String>,
        outcome: &'a mut Result<OperationOutput, DomainError>,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move {
            let key = *ctx.correlation_id().get().as_bytes();
            let state = self.states.lock().ok().and_then(|mut map| {
                let stack = map.get_mut(&key)?;
                let item = stack.pop();
                if stack.is_empty() {
                    map.remove(&key);
                }
                item
            });
            (self.after)(ctx, call, headers, state, outcome)
        })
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
        let before = run_before_chain(&chain, &ctx, &request, &headers, None).await;
        assert_eq!(before.entered, 1, "pair interceptor entered on the way in");
        let mut outcome = Ok(output(200));
        run_after_chain(&chain, before.entered, &ctx, &request, &headers, &mut outcome, None).await;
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
        let before = run_before_chain(&chain, &ctx, &request, &headers, None).await;
        assert_eq!(before.entered, 1, "short-circuiting pair is entered");
        let mut outcome = Ok(before.short_circuit.expect("short-circuit output"));
        run_after_chain(&chain, before.entered, &ctx, &request, &headers, &mut outcome, None).await;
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
        let before = run_before_chain(&chain, &ctx, &request, &headers, None).await;
        let mut outcome = Ok(output(200));
        run_after_chain(&chain, before.entered, &ctx, &request, &headers, &mut outcome, None).await;
        assert_eq!(
            outcome.expect_err("after failure replaces outcome").code(),
            "AFTER_FAIL",
            "outbound closure error became the outcome"
        );
    }

    #[tokio::test]
    async fn around_closure_passes_correlated_state_to_after() {
        let pair = super::intercept_around_fn(
            |_ctx, call, _headers| Ok((InterceptDecision::Continue, call.operation.len())),
            |_ctx, _call, _headers, state, outcome| {
                if let (Some(len), Ok(output)) = (state, outcome.as_mut()) {
                    output.metadata.insert(String::from("op_len"), len.to_string());
                }
                Ok(())
            },
        );
        let chain = vec![pair];
        let ctx = context();
        let request = call();
        let headers = BTreeMap::new();
        let before = run_before_chain(&chain, &ctx, &request, &headers, None).await;
        let mut outcome = Ok(output(200));
        run_after_chain(&chain, before.entered, &ctx, &request, &headers, &mut outcome, None).await;
        let out = outcome.expect("around ok");
        assert_eq!(out.metadata.get("op_len").map(String::as_str), Some("13"));
    }

    #[tokio::test]
    async fn around_closure_bounds_state_map_when_after_is_skipped() {
        use crate::interceptor::InvocationInterceptor as _;
        let interceptor = super::AroundClosureInterceptor {
            before: Arc::new(|_ctx: &CallContext, _call: &OperationCall, _headers: &BTreeMap<String, String>| {
                Ok((InterceptDecision::Continue, 1_u8))
            }),
            after: Arc::new(|_ctx: &CallContext, _call: &OperationCall, _headers: &BTreeMap<String, String>, _state: Option<u8>, _out: &mut Result<OperationOutput, DomainError>| Ok(())),
            states: Mutex::new(BTreeMap::new()),
        };
        let request = call();
        let headers = BTreeMap::new();
        for idx in 0..(super::MAX_AROUND_STATES + 16) {
            let mut bytes = [0_u8; 16];
            bytes[..8].copy_from_slice(&idx.to_le_bytes());
            let ctx = CallContext::new(
                TenantScope::Global,
                CorrelationId::new(Uuid::from_bytes(bytes)),
                CancellationToken::new(),
                ReadConsistency::Primary,
                ProjectionRole::Authenticated,
            );
            let _ = interceptor.before(&ctx, &request, &headers).await.expect("before ok");
        }
        let map_len = interceptor.states.lock().expect("states lock").len();
        assert_eq!(map_len, super::MAX_AROUND_STATES);
    }
}
