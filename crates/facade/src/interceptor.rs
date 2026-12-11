//! Typed call interceptors with onion (before/after) symmetry.
//!
//! The trait is transport-neutral for pipeline-based transports:
//! `before` runs in registration order and may short-circuit (for
//! example a cache hit); `after` runs in reverse order over the
//! interceptors that were entered and may transform the output or
//! the error. Protocol-specific metadata chains (for example the
//! gRPC metadata interceptor) remain separate. This trait is also
//! distinct from `StageHook`: stage hooks are synchronous,
//! status-only, and declared at chain positions, while interceptors
//! wrap the handler call itself and see its outcome. The pipeline
//! applies interceptors around handler invocation, after guard,
//! quota, and idempotency stages, so authentication always precedes
//! any short-circuit. A failing `before` is not entered (its own
//! `after` never runs); a short-circuiting `before` is entered. A
//! `before` failure becomes the outcome and the already-entered
//! interceptors still run their `after`; an `after` failure replaces
//! the outcome and stops the remaining unwind, breaking the exact
//! inverse order at that point. Short-circuits and `before` failures
//! skip the bulkhead permit, breaker check and recording, and
//! uniform charge entirely, so a cache interceptor keeps serving
//! while the breaker protects the handler. Accounting splits at the
//! same boundary: breaker and quota release see the pre-`after`
//! handler outcome, while idempotency and egress see the transformed
//! outcome. The bulkhead permit is dropped and ingress quota
//! released before `after` phases run, so `after` latency sits
//! outside both.

use std::collections::BTreeMap;
use std::sync::Arc;

use orion_contracts::{BoxFuture, CallContext, DomainError, OperationCall, OperationOutput};

/// Decision returned by [`InvocationInterceptor::before`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum InterceptDecision {
    /// Proceed toward the handler.
    Continue,
    /// Answer directly without invoking the handler.
    ShortCircuit(OperationOutput),
}

/// Builds a [`InvocationInterceptor`] from a `before` closure (the `intercept_fn` sugar).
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

/// Onion interceptor around handler invocation.
///
/// Both phases default to pass-through, so an interceptor implements
/// only the phase it needs.
pub trait InvocationInterceptor: Send + Sync {
    /// Runs before the handler, in registration order.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] to abort the call with that outcome.
    fn before<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: &'a OperationCall,
        _headers: &'a BTreeMap<String, String>,
    ) -> BoxFuture<'a, Result<InterceptDecision, DomainError>> {
        Box::pin(async move { Ok(InterceptDecision::Continue) })
    }

    /// Runs after the handler (or a short-circuit), in reverse order.
    ///
    /// Receives the mutable outcome so it can transform a successful
    /// output or recover from / replace an error.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] to replace the outcome with that error
    /// and stop the remaining unwind.
    fn after<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _call: &'a OperationCall,
        _headers: &'a BTreeMap<String, String>,
        _outcome: &'a mut Result<OperationOutput, DomainError>,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move { Ok(()) })
    }
}

/// Exception filter transforming an error outcome into a response.
///
/// Filters run outermost, after interceptor `after` phases: the
/// first filter returning `Some` output recovers the call and later
/// filters are not consulted. Unlike
/// [`ErrorRecoveryChain`](crate::request_hooks::ErrorRecoveryChain), which
/// only overrides the status code, a filter returns a full output:
/// recovery is explicit consumer policy, never a silent rewrite.
///
/// Filters observe only handler/interceptor outcomes (including
/// breaker, bulkhead, and charge failures mapped into outcomes);
/// pre-outcome stage rejections such as auth or quota failures never
/// reach filters. The error handed to a filter is already translated:
/// `Internal` messages are redacted by the framework before any
/// filter can see them. A recovered output completes the idempotency
/// lease like a handler success, so replays serve the recovered
/// payload. Implementations must not panic and should honor context
/// cancellation between attempts.
///
/// # Examples
///
/// ```
/// use orion_contracts::{
///     BoxFuture, CallContext, DomainError, OperationOutput,
/// };
/// use orion_facade::ErrorRecoverer;
///
/// #[derive(Debug)]
/// struct Fallback;
///
/// impl ErrorRecoverer for Fallback {
///     fn filter<'a>(
///         &'a self,
///         _ctx: &'a CallContext,
///         error: &'a DomainError,
///     ) -> BoxFuture<'a, Option<OperationOutput>> {
///         Box::pin(async move {
///             (error.code() == "INVOKER_FAILURE").then(|| OperationOutput {
///                 status: 200,
///                 payload: b"fallback".to_vec(),
///                 metadata: std::collections::BTreeMap::new(),
///             })
///         })
///     }
/// }
///
/// let _filter = Fallback;
/// ```
///
/// The pipeline consults registered filters outermost; see
/// `Pipeline::with_exception_filter`.
pub trait ErrorRecoverer: Send + Sync {
    /// Offers to recover from `error`, returning a response output.
    fn filter<'a>(
        &'a self,
        ctx: &'a CallContext,
        error: &'a DomainError,
    ) -> BoxFuture<'a, Option<OperationOutput>>;

    /// Offers to recover from `error` with the request headers visible.
    ///
    /// The pipeline consults this method; the default delegates to
    /// [`Self::filter`]. Decorators that must react to request
    /// headers (for example sealing recovered payloads) override it.
    fn filter_with_headers<'a>(
        &'a self,
        ctx: &'a CallContext,
        _headers: &'a BTreeMap<String, String>,
        error: &'a DomainError,
    ) -> BoxFuture<'a, Option<OperationOutput>> {
        self.filter(ctx, error)
    }
}

/// Result of running the `before` chain.
#[derive(Debug)]
pub(crate) struct BeforeRun {
    /// How many interceptors were entered (their `after` must run).
    pub(crate) entered: usize,
    /// Short-circuit output, when an interceptor answered directly.
    pub(crate) short_circuit: Option<OperationOutput>,
    /// Failure from a `before` phase, when the chain aborted.
    pub(crate) failure: Option<DomainError>,
}

/// Runs `before` phases in registration order.
pub(crate) async fn run_before_chain(
    interceptors: &[Arc<dyn InvocationInterceptor>],
    ctx: &CallContext,
    call: &OperationCall,
    headers: &BTreeMap<String, String>,
) -> BeforeRun {
    let mut run = BeforeRun { entered: 0, short_circuit: None, failure: None };
    for interceptor in interceptors {
        match interceptor.before(ctx, call, headers).await {
            Ok(InterceptDecision::Continue) => run.entered += 1,
            Ok(InterceptDecision::ShortCircuit(output)) => {
                run.entered += 1;
                run.short_circuit = Some(output);
                return run;
            }
            Err(error) => {
                run.failure = Some(error);
                return run;
            }
        }
    }
    run
}

/// Runs `after` phases in reverse order over the entered interceptors,
/// replacing the outcome when an `after` phase fails.
pub(crate) async fn run_after_chain(
    interceptors: &[Arc<dyn InvocationInterceptor>],
    entered: usize,
    ctx: &CallContext,
    call: &OperationCall,
    headers: &BTreeMap<String, String>,
    outcome: &mut Result<OperationOutput, DomainError>,
) {
    for interceptor in interceptors[..entered.min(interceptors.len())].iter().rev() {
        if let Err(error) = interceptor.after(ctx, call, headers, outcome).await {
            *outcome = Err(error);
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use orion_contracts::{
        CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind, OperationCall,
        ProjectionRole, ReadConsistency, TenantScope, Uuid,
    };

    use super::{InvocationInterceptor, InterceptDecision, intercept_fn, run_after_chain, run_before_chain};
    use orion_contracts::{BoxFuture, OperationOutput};

    fn context() -> CallContext {
        CallContext::new(
            TenantScope::Global,
            CorrelationId::new(Uuid::from_bytes([9; 16])),
            CancellationToken::new(),
            ReadConsistency::Primary,
            ProjectionRole::Authenticated,
        )
    }

    fn call() -> OperationCall {
        OperationCall {
            operation: String::from("orders.create"),
            payload: Vec::new(),
            metadata: std::collections::BTreeMap::new(),
        }
    }

    fn output(status: u16) -> OperationOutput {
        OperationOutput {
            status,
            payload: Vec::new(),
            metadata: std::collections::BTreeMap::new(),
        }
    }

    #[derive(Debug)]
    struct Recorder {
        name: &'static str,
        trace: std::sync::Arc<Mutex<Vec<String>>>,
        decision: InterceptDecision,
        fail_before: bool,
        fail_after: bool,
    }

    impl Recorder {
        fn continuing(name: &'static str, trace: std::sync::Arc<Mutex<Vec<String>>>) -> Self {
            Self { name, trace, decision: InterceptDecision::Continue, fail_before: false, fail_after: false }
        }
    }

    impl InvocationInterceptor for Recorder {
        fn before<'a>(
            &'a self,
            _ctx: &'a CallContext,
            _call: &'a OperationCall,
            _headers: &'a BTreeMap<String, String>,
        ) -> BoxFuture<'a, Result<InterceptDecision, DomainError>> {
            Box::pin(async move {
                self.trace.lock().expect("trace lock").push(format!("{}-before", self.name));
                if self.fail_before {
                    return Err(DomainError::new(ErrorKind::Internal, "REC_FAIL", "before failed"));
                }
                Ok(self.decision.clone())
            })
        }

        fn after<'a>(
            &'a self,
            _ctx: &'a CallContext,
            _call: &'a OperationCall,
            _headers: &'a BTreeMap<String, String>,
            _outcome: &'a mut Result<OperationOutput, DomainError>,
        ) -> BoxFuture<'a, Result<(), DomainError>> {
            Box::pin(async move {
                self.trace.lock().expect("trace lock").push(format!("{}-after", self.name));
                if self.fail_after {
                    return Err(DomainError::new(ErrorKind::Internal, "REC_AFTER_FAIL", "after failed"));
                }
                Ok(())
            })
        }
    }

    fn run<F>(f: F)
    where
        F: std::future::Future<Output = ()>,
    {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("current-thread runtime")
            .block_on(f);
    }

    #[test]
    fn onion_order_before_forward_after_reverse() {
        run(async {
            let trace = std::sync::Arc::new(Mutex::new(Vec::new()));
            let a: std::sync::Arc<dyn InvocationInterceptor> =
                std::sync::Arc::new(Recorder::continuing("a", std::sync::Arc::clone(&trace)));
            let b: std::sync::Arc<dyn InvocationInterceptor> =
                std::sync::Arc::new(Recorder::continuing("b", std::sync::Arc::clone(&trace)));
            let chain = vec![a, b];
            let ctx = context();
            let call = call();
            let headers = BTreeMap::new();
            let before = run_before_chain(&chain, &ctx, &call, &headers).await;
            assert_eq!(before.entered, 2);
            assert!(before.short_circuit.is_none() && before.failure.is_none());
            let mut outcome = Ok(output(200));
            run_after_chain(&chain, before.entered, &ctx, &call, &headers, &mut outcome).await;
            assert_eq!(
                trace.lock().expect("trace lock").as_slice(),
                ["a-before", "b-before", "b-after", "a-after"]
            );
        });
    }

    #[test]
    fn short_circuit_skips_inner_before_but_unwinds_entered() {
        run(async {
            let trace = std::sync::Arc::new(Mutex::new(Vec::new()));
            let a: std::sync::Arc<dyn InvocationInterceptor> =
                std::sync::Arc::new(Recorder::continuing("a", std::sync::Arc::clone(&trace)));
            let b: std::sync::Arc<dyn InvocationInterceptor> = std::sync::Arc::new(Recorder {
                name: "b",
                trace: std::sync::Arc::clone(&trace),
                decision: InterceptDecision::ShortCircuit(output(200)),
                fail_before: false,
                fail_after: false,
            });
            let c: std::sync::Arc<dyn InvocationInterceptor> =
                std::sync::Arc::new(Recorder::continuing("c", std::sync::Arc::clone(&trace)));
            let chain = vec![a, b, c];
            let ctx = context();
            let call = call();
            let headers = BTreeMap::new();
            let before = run_before_chain(&chain, &ctx, &call, &headers).await;
            assert_eq!(before.entered, 2, "short-circuiting interceptor is entered");
            let mut outcome = Ok(before.short_circuit.expect("cached output"));
            assert_eq!(outcome.as_ref().expect("ok outcome").status, 200);
            run_after_chain(&chain, before.entered, &ctx, &call, &headers, &mut outcome).await;
            assert_eq!(
                trace.lock().expect("trace lock").as_slice(),
                ["a-before", "b-before", "b-after", "a-after"],
                "c never enters; unwind covers b then a"
            );
        });
    }

    #[test]
    fn before_failure_unwinds_only_already_entered() {
        run(async {
            let trace = std::sync::Arc::new(Mutex::new(Vec::new()));
            let a: std::sync::Arc<dyn InvocationInterceptor> =
                std::sync::Arc::new(Recorder::continuing("a", std::sync::Arc::clone(&trace)));
            let b: std::sync::Arc<dyn InvocationInterceptor> = std::sync::Arc::new(Recorder {
                name: "b",
                trace: std::sync::Arc::clone(&trace),
                decision: InterceptDecision::Continue,
                fail_before: true,
                fail_after: false,
            });
            let chain = vec![a, b];
            let ctx = context();
            let call = call();
            let headers = BTreeMap::new();
            let before = run_before_chain(&chain, &ctx, &call, &headers).await;
            assert_eq!(before.entered, 1, "failing interceptor is not entered");
            let mut outcome = Err(before.failure.expect("before error"));
            run_after_chain(&chain, before.entered, &ctx, &call, &headers, &mut outcome).await;
            assert_eq!(outcome.expect_err("still failing").code(), "REC_FAIL");
            assert_eq!(
                trace.lock().expect("trace lock").as_slice(),
                ["a-before", "b-before", "a-after"]
            );
        });
    }

    #[test]
    fn after_failure_replaces_outcome_and_stops_unwind() {
        run(async {
            let trace = std::sync::Arc::new(Mutex::new(Vec::new()));
            let a: std::sync::Arc<dyn InvocationInterceptor> =
                std::sync::Arc::new(Recorder::continuing("a", std::sync::Arc::clone(&trace)));
            let b: std::sync::Arc<dyn InvocationInterceptor> = std::sync::Arc::new(Recorder {
                name: "b",
                trace: std::sync::Arc::clone(&trace),
                decision: InterceptDecision::Continue,
                fail_before: false,
                fail_after: true,
            });
            let chain = vec![a, b];
            let ctx = context();
            let call = call();
            let headers = BTreeMap::new();
            let before = run_before_chain(&chain, &ctx, &call, &headers).await;
            assert_eq!(before.entered, 2);
            let mut outcome = Ok(output(200));
            run_after_chain(&chain, before.entered, &ctx, &call, &headers, &mut outcome).await;
            assert_eq!(outcome.expect_err("after failure replaces outcome").code(), "REC_AFTER_FAIL");
            assert_eq!(
                trace.lock().expect("trace lock").as_slice(),
                ["a-before", "b-before", "b-after"],
                "outer a-after must not run after an inner after failure"
            );
        });
    }

    #[tokio::test]
    async fn intercept_fn_short_circuits_and_propagates_errors() {
        let short = intercept_fn(|_ctx, _call, _headers| {
            Ok(InterceptDecision::ShortCircuit(output(299)))
        });
        let decision = short.before(&context(), &call(), &BTreeMap::new()).await.expect("decision");
        assert_eq!(decision, InterceptDecision::ShortCircuit(output(299)), "closure decision returned");

        let failing = intercept_fn(|_ctx, _call, _headers| {
            Err(DomainError::new(ErrorKind::Forbidden, "STOP", "stop"))
        });
        assert!(
            failing.before(&context(), &call(), &BTreeMap::new()).await.is_err(),
            "closure error propagates"
        );
    }
}
