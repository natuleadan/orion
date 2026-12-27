//! Deterministic outbound webhook dispatch with a bounded, injected retry budget.

use orion_contracts::{BoxFuture, CallContext, CancellationToken, DomainError, ErrorKind, OperationCall, OutboundHttpPort};
use orion_resilience::RetryPolicy;

/// Retry decision derived from an HTTP response status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RetryClass {
    /// A non-retryable success (`2xx`, `3xx`, or any other non-failure status).
    Delivered,
    /// A transient failure (`429` or `5xx`) eligible for a bounded retry.
    Retryable,
    /// A permanent client error (`4xx` other than `429`); never retried.
    Rejected,
}

/// Classifies `status` as delivered, retryable, or rejected.
///
/// `429` and any `5xx` are the only retryable statuses; every other `4xx` is
/// terminal. All remaining statuses are treated as delivery.
///
/// # Examples
///
/// ```
/// use orion_server::webhook_dispatch::{classify_status, RetryClass};
///
/// assert_eq!(classify_status(200), RetryClass::Delivered);
/// assert_eq!(classify_status(302), RetryClass::Delivered);
/// assert_eq!(classify_status(429), RetryClass::Retryable);
/// assert_eq!(classify_status(503), RetryClass::Retryable);
/// assert_eq!(classify_status(400), RetryClass::Rejected);
/// ```
#[must_use]
pub const fn classify_status(status: u16) -> RetryClass {
    if status == 429 || (status >= 500 && status <= 599) {
        RetryClass::Retryable
    } else if status >= 400 && status <= 499 {
        RetryClass::Rejected
    } else {
        RetryClass::Delivered
    }
}

/// Injected delay sink used between retry attempts.
///
/// The dispatcher never waits on its own, so a test sink can record delays
/// without any real sleep.
pub trait Backoff: Send + Sync {
    /// Resolves after `delay_ms`, or records it in a test implementation.
    fn wait(&self, delay_ms: u64) -> BoxFuture<'_, ()>;

    /// Waits via [`Self::wait`], polling the token every 10 ms so
    /// cancellation is observed during the wait. Returns `true`
    /// when the token was cancelled before the wait completed.
    fn wait_cancellable<'a>(&'a self, delay_ms: u64, token: &'a CancellationToken) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let mut fut = core::pin::pin!(self.wait(delay_ms));
            loop {
                if token.is_cancelled() {
                    return true;
                }
                let ready = {
                    let waker = core::task::Waker::noop();
                    let mut context = core::task::Context::from_waker(waker);
                    matches!(fut.as_mut().poll(&mut context), core::task::Poll::Ready(()))
                };
                if ready {
                    return token.is_cancelled();
                }
                if tokio::runtime::Handle::try_current().is_ok() {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                } else {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
            }
        })
    }
}

/// Observable result of a bounded webhook dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
#[non_exhaustive]
pub enum DispatchOutcome {
    /// The endpoint accepted the delivery.
    Delivered {
        /// Final HTTP status observed.
        status: u16,
        /// Total number of outbound attempts made.
        attempts: u32,
    },
    /// The endpoint rejected the delivery with a terminal `4xx`.
    Rejected {
        /// Final HTTP status observed.
        status: u16,
        /// Total number of outbound attempts made.
        attempts: u32,
    },
    /// Retryable statuses persisted until the attempt budget was spent.
    RetriesExhausted {
        /// Final HTTP status observed.
        status: u16,
        /// Total number of outbound attempts made.
        attempts: u32,
    },
}

impl DispatchOutcome {
    /// Returns the final HTTP status observed.
    #[must_use]
    pub const fn status(&self) -> u16 {
        match self {
            Self::Delivered { status, .. }
            | Self::Rejected { status, .. }
            | Self::RetriesExhausted { status, .. } => *status,
        }
    }

    /// Returns the total number of outbound attempts made.
    #[must_use]
    pub const fn attempts(&self) -> u32 {
        match self {
            Self::Delivered { attempts, .. }
            | Self::Rejected { attempts, .. }
            | Self::RetriesExhausted { attempts, .. } => *attempts,
        }
    }

    /// Reports whether the delivery was accepted.
    #[must_use]
    pub const fn is_delivered(&self) -> bool {
        matches!(self, Self::Delivered { .. })
    }
}

/// Deterministic webhook dispatcher over an [`OutboundHttpPort`].
///
/// Each attempt resends the identical `OperationCall` bytes through the
/// injected port. The [`RetryPolicy`] caps the attempt budget and supplies the
/// backoff schedule; the [`Backoff`] sink applies each delay.
///
/// # Examples
///
/// ```
/// use std::collections::{BTreeMap, VecDeque};
/// use std::future::Future;
/// use std::sync::Mutex;
/// use std::task::{Context, Poll, Waker};
///
/// use orion_contracts::{BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, OperationCall, OperationOutput, OutboundHttpPort, ProjectionRole, ReadConsistency, TenantScope};
/// use orion_server::webhook_dispatch::{Backoff, WebhookDispatcher};
/// use orion_resilience::RetryPolicy;
///
/// struct Scripted(Mutex<VecDeque<u16>>);
/// impl OutboundHttpPort for Scripted {
///     fn send<'a>(&'a self, _: &'a CallContext, _: OperationCall) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
///         let status = self.0.lock().expect("status").pop_front().unwrap_or(200);
///         Box::pin(async move { Ok(OperationOutput { status, payload: Vec::new(), metadata: BTreeMap::new() }) })
///     }
/// }
/// struct NoWait;
/// impl Backoff for NoWait {
///     fn wait(&self, _: u64) -> BoxFuture<'_, ()> { Box::pin(async {}) }
/// }
/// fn block_on<F: Future>(future: F) -> F::Output {
///     let mut future = Box::pin(future);
///     let waker = Waker::noop();
///     let mut cx = Context::from_waker(waker);
///     match future.as_mut().poll(&mut cx) {
///         Poll::Ready(value) => value,
///         Poll::Pending => panic!("mock future must be ready"),
///     }
/// }
///
/// let ctx = CallContext::new(TenantScope::Global, CorrelationId::default(), CancellationToken::new(), ReadConsistency::Primary, ProjectionRole::default());
/// let http = Scripted(Mutex::new(VecDeque::from([503, 200])));
/// let backoff = NoWait;
/// let dispatcher = WebhookDispatcher::new(&http, RetryPolicy::new(2, 1, 1), &backoff);
/// let call = OperationCall { operation: String::from("webhook.deliver"), payload: Vec::new(), metadata: BTreeMap::new() };
/// let outcome = block_on(dispatcher.dispatch(&ctx, call)).expect("dispatch");
/// assert!(outcome.is_delivered());
/// assert_eq!(outcome.status(), 200);
/// assert_eq!(outcome.attempts(), 2);
/// ```
pub struct WebhookDispatcher<'a> {
    http: &'a dyn OutboundHttpPort,
    retry: RetryPolicy,
    backoff: &'a dyn Backoff,
    predicate: Option<orion_resilience::RetryPredicateFn>,
}

impl core::fmt::Debug for WebhookDispatcher<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Trait-object ports are opaque; only the bounded policy is observable.
        formatter
            .debug_struct("WebhookDispatcher")
            .field("retry", &self.retry)
            .finish_non_exhaustive()
    }
}

impl<'a> WebhookDispatcher<'a> {
    /// Creates a dispatcher from an outbound port, policy, and delay sink.
    #[must_use]
    pub const fn new(
        http: &'a dyn OutboundHttpPort,
        retry: RetryPolicy,
        backoff: &'a dyn Backoff,
    ) -> Self {
        Self { http, retry, backoff, predicate: None }
    }

    /// Replaces the status predicate consulted before each retry
    /// (the delivered/rejected classification is unchanged).
    #[must_use]
    pub fn with_retry_predicate(mut self, predicate: orion_resilience::RetryPredicateFn) -> Self {
        self.predicate = Some(predicate);
        self
    }

    fn retry_delay(&self, attempt: u32, status: u16, method_class: orion_resilience::RetryMethodClass, entropy_seed: u64) -> Option<u64> {
        let allowed = self.predicate.as_ref().is_none_or(|predicate| {
            predicate.should_retry(&orion_resilience::RetryContext {
                signal: orion_resilience::RetrySignal::Status(status),
                method_class,
            })
        });
        if allowed {
            let entropy = entropy_seed ^ (u64::from(status) << 32) ^ u64::from(attempt).wrapping_mul(0x9E37_79B9_7F4A_7C15);
            self.retry.delay_for_attempt_with_entropy(attempt, entropy)
        } else {
            None
        }
    }

    /// Sends `call`, retrying only `429`/`5xx` within the injected budget.
    ///
    /// Every attempt resends the same `OperationCall`, so retries are
    /// byte-identical. A terminal `4xx` stops immediately without a retry.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] from the outbound port unchanged; transport
    /// failures are not retried because retry decisions use response status.
    pub async fn dispatch(
        &self,
        ctx: &CallContext,
        call: OperationCall,
    ) -> Result<DispatchOutcome, DomainError> {
        let entropy_seed = {
            let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
            for byte in format!("{}", ctx.correlation_id().get()).bytes() {
                hash ^= u64::from(byte);
                hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
            }
            hash
        };
        let method_class = call
            .metadata
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("method"))
            .map_or(orion_resilience::RetryMethodClass::Unknown, |(_, method)| {
                orion_resilience::method_class_for(method)
            });
        let mut attempt = 0_u32;
        loop {
            if ctx.cancellation().is_cancelled() {
                return Err(DomainError::new(orion_contracts::ErrorKind::Cancelled, "WEBHOOK_CANCELLED", "webhook dispatch cancelled"));
            }
            // Clone is the retransmission payload: each attempt must send the
            // same bytes because the port consumes `OperationCall` by value.
            let output = self.http.send(ctx, call.clone()).await?;
            let status = output.status;
            let attempts = attempt + 1;
            match classify_status(status) {
                RetryClass::Delivered => {
                    return Ok(DispatchOutcome::Delivered { status, attempts });
                }
                RetryClass::Rejected => {
                    return Ok(DispatchOutcome::Rejected { status, attempts });
                }
                RetryClass::Retryable => match self.retry_delay(attempt, status, method_class, entropy_seed) {
                    Some(delay) => {
                        if self.backoff.wait_cancellable(delay, ctx.cancellation()).await {
                            return Err(DomainError::new(ErrorKind::Cancelled, "WEBHOOK_CANCELLED", "webhook dispatch cancelled during retry wait"));
                        }
                        attempt += 1;
                    }
                    None => {
                        return Ok(DispatchOutcome::RetriesExhausted { status, attempts });
                    }
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, VecDeque};
    use std::future::Future;
    use std::sync::Mutex;
    use std::task::{Context, Poll, Waker};

    use orion_contracts::{
        BoxFuture, CallContext, CancellationToken, CorrelationId, DomainError, OperationCall,
        OperationOutput, OutboundHttpPort, ProjectionRole, ReadConsistency, TenantScope,
    };
    use orion_resilience::RetryPolicy;

    use super::{classify_status, Backoff, DispatchOutcome, RetryClass, WebhookDispatcher};

    fn block_on<F: Future>(future: F) -> F::Output {
        let mut future = core::pin::pin!(future);
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        match future.as_mut().poll(&mut cx) {
            Poll::Ready(value) => value,
            Poll::Pending => panic!("scripted future must be immediately ready"),
        }
    }

    fn context() -> CallContext {
        CallContext::new(
            TenantScope::Global,
            CorrelationId::default(),
            CancellationToken::new(),
            ReadConsistency::Primary,
            ProjectionRole::default(),
        )
    }

    fn call() -> OperationCall {
        OperationCall {
            operation: String::from("webhook.deliver"),
            payload: b"payload".to_vec(),
            metadata: BTreeMap::new(),
        }
    }

    struct ScriptedHttp {
        statuses: Mutex<VecDeque<u16>>,
        calls: Mutex<usize>,
    }

    impl ScriptedHttp {
        fn new(statuses: [u16; 3]) -> Self {
            Self {
                statuses: Mutex::new(statuses.into_iter().collect()),
                calls: Mutex::new(0),
            }
        }

        fn calls(&self) -> usize {
            *self.calls.lock().expect("calls")
        }
    }

    impl OutboundHttpPort for ScriptedHttp {
        fn send<'a>(
            &'a self,
            _: &'a CallContext,
            _: OperationCall,
        ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
            let status = self.statuses.lock().expect("statuses").pop_front().unwrap_or(200);
            *self.calls.lock().expect("calls") += 1;
            Box::pin(async move {
                Ok(OperationOutput {
                    status,
                    payload: Vec::new(),
                    metadata: BTreeMap::new(),
                })
            })
        }
    }

    struct RecordingBackoff {
        delays: Mutex<Vec<u64>>,
    }

    impl Backoff for RecordingBackoff {
        fn wait(&self, delay_ms: u64) -> BoxFuture<'_, ()> {
            Box::pin(async move {
                self.delays.lock().expect("delays").push(delay_ms);
            })
        }
    }

    #[test]
    fn status_classes_keep_429_and_5xx_retryable_but_4xx_terminal() {
        assert_eq!(classify_status(429), RetryClass::Retryable);
        assert_eq!(classify_status(500), RetryClass::Retryable);
        assert_eq!(classify_status(503), RetryClass::Retryable);
        assert_eq!(classify_status(400), RetryClass::Rejected);
        assert_eq!(classify_status(404), RetryClass::Rejected);
        assert_eq!(classify_status(200), RetryClass::Delivered);
        assert_eq!(classify_status(302), RetryClass::Delivered);
    }

    #[test]
    fn retryable_status_is_retried_with_injected_backoff() {
        let http = ScriptedHttp::new([503, 200, 200]);
        let backoff = RecordingBackoff { delays: Mutex::new(Vec::new()) };
        let dispatcher = WebhookDispatcher::new(&http, RetryPolicy::new(2, 10, 40), &backoff);
        let outcome = block_on(dispatcher.dispatch(&context(), call())).expect("dispatch");
        assert!(outcome.is_delivered(), "transient failure recovers");
        assert_eq!(outcome.status(), 200);
        assert_eq!(outcome.attempts(), 2, "one retry after the initial try");
        assert_eq!(http.calls(), 2, "port observes exactly two calls");
        assert_eq!(*backoff.delays.lock().expect("delays"), vec![10]);
    }

    #[test]
    fn rate_limit_is_retried_like_a_server_failure() {
        let http = ScriptedHttp::new([429, 200, 200]);
        let backoff = RecordingBackoff { delays: Mutex::new(Vec::new()) };
        let dispatcher = WebhookDispatcher::new(&http, RetryPolicy::new(2, 10, 40), &backoff);
        let outcome = block_on(dispatcher.dispatch(&context(), call())).expect("dispatch");
        assert!(outcome.is_delivered(), "429 recovers after a bounded retry");
        assert_eq!(outcome.attempts(), 2);
        assert_eq!(http.calls(), 2);
    }

    #[test]
    fn terminal_4xx_is_never_retried() {
        let http = ScriptedHttp::new([404, 200, 200]);
        let backoff = RecordingBackoff { delays: Mutex::new(Vec::new()) };
        let dispatcher = WebhookDispatcher::new(&http, RetryPolicy::new(5, 10, 40), &backoff);
        let outcome = block_on(dispatcher.dispatch(&context(), call())).expect("dispatch");
        assert_eq!(outcome, DispatchOutcome::Rejected { status: 404, attempts: 1 });
        assert_eq!(http.calls(), 1, "no retry for a terminal 4xx");
        assert!(backoff.delays.lock().expect("delays").is_empty(), "no delay applied");
    }

    #[test]
    fn persistent_retryable_status_spends_the_bounded_budget() {
        let http = ScriptedHttp::new([500, 503, 502]);
        let backoff = RecordingBackoff { delays: Mutex::new(Vec::new()) };
        let dispatcher = WebhookDispatcher::new(&http, RetryPolicy::new(2, 10, 40), &backoff);
        let outcome = block_on(dispatcher.dispatch(&context(), call())).expect("dispatch");
        assert_eq!(
            outcome,
            DispatchOutcome::RetriesExhausted { status: 502, attempts: 3 }
        );
        assert_eq!(http.calls(), 3, "initial try plus two retries");
        assert_eq!(*backoff.delays.lock().expect("delays"), vec![10, 20]);
    }

    #[test]
    fn zero_retry_budget_makes_one_attempt() {
        let http = ScriptedHttp::new([500, 200, 200]);
        let backoff = RecordingBackoff { delays: Mutex::new(Vec::new()) };
        let dispatcher = WebhookDispatcher::new(&http, RetryPolicy::new(0, 10, 40), &backoff);
        let outcome = block_on(dispatcher.dispatch(&context(), call())).expect("dispatch");
        assert_eq!(outcome.status(), 500);
        assert_eq!(outcome.attempts(), 1);
        assert_eq!(http.calls(), 1);
        assert!(backoff.delays.lock().expect("delays").is_empty());
    }
}
