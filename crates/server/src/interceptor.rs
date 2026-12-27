//! Typed call interceptors with onion (before/after) symmetry.
//!
//! The trait is transport-neutral for pipeline-based transports:
//! `before` phases run front-to-back and may stop the call early
//! (for example a cache hit); `after` phases unwind back-to-front
//! over the interceptors whose `before` completed, and may
//! transform the output or the error. Protocol-specific metadata chains (for example the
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
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum InterceptDecision {
    /// Proceed toward the handler.
    Continue,
    /// Proceed toward the handler with a replaced call context (the
    /// replacement is derived from the received context; later
    /// interceptors and the handler observe it).
    ContinueWithContext(CallContext),
    /// Answer directly without invoking the handler.
    ShortCircuit(OperationOutput),
}

#[path = "interceptor_closure.rs"]
mod closure;

pub use closure::{intercept_around_fn, intercept_both_fn, intercept_fn};

/// Onion interceptor around handler invocation.
///
/// Both phases default to pass-through, so an interceptor implements
/// only the phase it needs.
pub trait InvocationInterceptor: Send + Sync {
    /// First phase: runs ahead of the handler in the order interceptors were added.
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

    /// Second phase: runs while unwinding, after the handler or a short-circuit.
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

/// Pluggable request-body validator consulted by the pipeline before
    /// the handler runs (after declarative schema validation). Rejection
    /// fails the call with the validator's error unchanged.
pub trait BodyChecker: Send + Sync {
    /// Validates `body` for this call.
    ///
    /// # Errors
    ///
    /// Returns the [`DomainError`] the call fails with.
    fn validate_body(&self, ctx: &CallContext, body: &[u8]) -> Result<(), DomainError>;
}

/// Error recoverer transforming an error outcome into a response.
///
/// Recoverers run outermost, after interceptor `after` phases: the
/// first recoverer returning `Some` output recovers the call and
/// later recoverers are not consulted. Unlike
/// [`ErrorRecoveryChain`](crate::request_hooks::ErrorRecoveryChain), which
/// only overrides the status code, a recoverer returns a full output:
/// recovery is explicit consumer policy, never a silent rewrite.
///
/// Recoverers observe handler/interceptor outcomes (including
/// breaker, bulkhead, and charge failures mapped into outcomes) and,
/// via `recover_pre_handler`, pre-handler stage failures such as
/// resolve, auth, or quota rejections. The error handed to a recoverer is
/// already translated:
/// `Internal` messages are redacted by the framework before any
/// recoverer can see them. A recovered output completes the idempotency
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
/// use orion_server::ErrorRecoverer;
///
/// #[derive(Debug)]
/// struct Fallback;
///
/// impl ErrorRecoverer for Fallback {
///     fn try_recover<'a>(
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
/// let _recoverer = Fallback;
/// ```
///
/// The pipeline consults registered recoverers in reverse
/// registration order (last registered first); see
/// `Pipeline::with_error_recoverer`.
pub trait ErrorRecoverer: Send + Sync {
    /// Offers to recover from `error`, returning a response output.
    fn try_recover<'a>(
        &'a self,
        ctx: &'a CallContext,
        error: &'a DomainError,
    ) -> BoxFuture<'a, Option<OperationOutput>>;

    /// Offers to recover from `error` with the request headers visible.
    ///
    /// The pipeline consults this method; the default delegates to
    /// [`Self::try_recover`]. Decorators that must react to request
    /// headers (for example sealing recovered payloads) override it.
    fn try_recover_with_headers<'a>(
        &'a self,
        ctx: &'a CallContext,
        _headers: &'a BTreeMap<String, String>,
        error: &'a DomainError,
    ) -> BoxFuture<'a, Option<OperationOutput>> {
        self.try_recover(ctx, error)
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
    /// Replacement context produced by the chain, when any interceptor
    /// returned `ContinueWithContext`.
    pub(crate) ctx: Option<CallContext>,
}

/// Runs `before` phases in registration order.
pub(crate) async fn run_before_chain(
    interceptors: &[Arc<dyn InvocationInterceptor>],
    ctx: &CallContext,
    call: &OperationCall,
    headers: &BTreeMap<String, String>,
    panic_sink: Option<&Arc<dyn orion_contracts::LogSink>>,
) -> BeforeRun {
    let mut run = BeforeRun { entered: 0, short_circuit: None, failure: None, ctx: None };
    let mut current: Option<CallContext> = None;
    for interceptor in interceptors {
        let effective: &CallContext = current.as_ref().unwrap_or(ctx);
        match crate::pipeline::panic_guard::catch_future_labeled("interceptor-before", panic_sink, || interceptor.before(effective, call, headers)).await {
            Ok(Ok(InterceptDecision::Continue)) => run.entered += 1,
            Ok(Ok(InterceptDecision::ContinueWithContext(replacement))) => {
                run.entered += 1;
                let mut replacement = replacement;
                if replacement.extension_state::<crate::state::DispatchExtensions>().is_none()
                    && let Some(extensions) = effective.extension_state::<crate::state::DispatchExtensions>()
                {
                    let erased: Arc<dyn std::any::Any + Send + Sync> = extensions;
                    replacement = replacement.with_extension_state(erased);
                }
                if replacement.deadline_at_ms().is_none()
                    && let Some(deadline) = effective.deadline_at_ms()
                {
                    replacement = replacement.with_deadline_at_ms(deadline);
                }
                current = Some(replacement);
            }
            Ok(Ok(InterceptDecision::ShortCircuit(output))) => {
                run.entered += 1;
                run.short_circuit = Some(output);
                run.ctx = current;
                return run;
            }
            Ok(Err(error)) | Err(error) => {
                run.failure = Some(error);
                run.ctx = current;
                return run;
            }
        }
    }
    run.ctx = current;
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
    panic_sink: Option<&Arc<dyn orion_contracts::LogSink>>,
) {
    for interceptor in interceptors[..entered.min(interceptors.len())].iter().rev() {
        match crate::pipeline::panic_guard::catch_future_labeled("interceptor-after", panic_sink, || interceptor.after(ctx, call, headers, outcome)).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) | Err(error) => {
                *outcome = Err(error);
                return;
            }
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
            let before = run_before_chain(&chain, &ctx, &call, &headers, None).await;
            assert_eq!(before.entered, 2);
            assert!(before.short_circuit.is_none() && before.failure.is_none());
            let mut outcome = Ok(output(200));
            run_after_chain(&chain, before.entered, &ctx, &call, &headers, &mut outcome, None).await;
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
            let before = run_before_chain(&chain, &ctx, &call, &headers, None).await;
            assert_eq!(before.entered, 2, "short-circuiting interceptor is entered");
            let mut outcome = Ok(before.short_circuit.expect("cached output"));
            assert_eq!(outcome.as_ref().expect("ok outcome").status, 200);
            run_after_chain(&chain, before.entered, &ctx, &call, &headers, &mut outcome, None).await;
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
            let before = run_before_chain(&chain, &ctx, &call, &headers, None).await;
            assert_eq!(before.entered, 1, "failing interceptor is not entered");
            let mut outcome = Err(before.failure.expect("before error"));
            run_after_chain(&chain, before.entered, &ctx, &call, &headers, &mut outcome, None).await;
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
            let before = run_before_chain(&chain, &ctx, &call, &headers, None).await;
            assert_eq!(before.entered, 2);
            let mut outcome = Ok(output(200));
            run_after_chain(&chain, before.entered, &ctx, &call, &headers, &mut outcome, None).await;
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
        assert!(
            matches!(&decision, InterceptDecision::ShortCircuit(out) if out.status == 299),
            "closure decision returned: {decision:?}"
        );

        let failing = intercept_fn(|_ctx, _call, _headers| {
            Err(DomainError::new(ErrorKind::Forbidden, "STOP", "stop"))
        });
        assert!(
            failing.before(&context(), &call(), &BTreeMap::new()).await.is_err(),
            "closure error propagates"
        );
    }
}
