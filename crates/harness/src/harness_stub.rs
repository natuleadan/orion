//! Recording stub invoker for harness tests.
//!
//! [`StubInvoker`] implements the public [`OperationInvoker`] port
//! so harness tests can exercise pipelines with a deterministic
//! responder instead of hand-writing a double per test. Every
//! call is recorded (operation name, authenticated subject seen
//! by the handler chain, payload) for later assertions.

use std::sync::{Arc, Mutex};

use orion_contracts::{
    BoxFuture, CallContext, DomainError, OperationCall, OperationInvoker, OperationOutput,
};

/// One call recorded by a [`StubInvoker`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedCall {
    /// Operation name from the invocation.
    pub operation: String,
    /// Authenticated subject attached to the invocation context, if any.
    pub subject: Option<String>,
    /// Invocation payload bytes.
    pub payload: Vec<u8>,
}

type Responder = Arc<dyn Fn(&CallContext, &OperationCall) -> OperationOutput + Send + Sync>;

/// Deterministic [`OperationInvoker`] double for tests.
///
/// Responds with a fixed output, or delegates to a responder
/// closure when built with [`StubInvoker::with_responder`]. Calls
/// are recorded in order and can be inspected afterwards.
///
/// # Panics
///
/// Panics when the calls lock is poisoned while recording a call
/// (see the accessor documentation).
pub struct StubInvoker {
    fixed: OperationOutput,
    responder: Option<Responder>,
    calls: Arc<Mutex<Vec<RecordedCall>>>,
}

impl core::fmt::Debug for StubInvoker {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StubInvoker").finish_non_exhaustive()
    }
}

impl StubInvoker {
    /// Creates a stub that always responds with `output`.
    #[must_use]
    pub fn new(output: OperationOutput) -> Self {
        Self { fixed: output, responder: None, calls: Arc::new(Mutex::new(Vec::new())) }
    }

    /// Creates a stub whose output is computed per call by `responder`.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_contracts::{CallContext, OperationCall, OperationOutput};
    /// use orion_harness::StubInvoker;
    ///
    /// let stub = StubInvoker::with_responder(|_ctx, call| OperationOutput {
    ///     status: 200,
    ///     payload: call.operation.clone().into_bytes(),
    ///     metadata: std::collections::BTreeMap::new(),
    /// });
    /// assert_eq!(stub.call_count(), 0);
    /// ```
    #[must_use]
    pub fn with_responder<F>(responder: F) -> Self
    where
        F: Fn(&CallContext, &OperationCall) -> OperationOutput + Send + Sync + 'static,
    {
        Self {
            fixed: OperationOutput {
                status: 200,
                payload: Vec::new(),
                metadata: std::collections::BTreeMap::new(),
            },
            responder: Some(Arc::new(responder)),
            calls: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Returns a snapshot of every recorded call, in invocation order.
    /// # Panics
    ///
    /// Panics when the calls lock is poisoned.
    #[must_use]
    pub fn calls(&self) -> Vec<RecordedCall> {
        self.calls.lock().expect("stub invoker calls lock poisoned").clone()
    }

    /// Returns how many calls have been recorded.
    /// # Panics
    ///
    /// Panics when the calls lock is poisoned.
    #[must_use]
    pub fn call_count(&self) -> usize {
        self.calls.lock().expect("stub invoker calls lock poisoned").len()
    }

    /// Returns the authenticated subject of the most recent call, if any.
    /// # Panics
    ///
    /// Panics when the calls lock is poisoned.
    #[must_use]
    pub fn last_subject(&self) -> Option<String> {
        self.calls
            .lock()
            .expect("stub invoker calls lock poisoned")
            .last()
            .and_then(|call| call.subject.clone())
    }

    /// Drops every recorded call.
    /// # Panics
    ///
    /// Panics when the calls lock is poisoned.
    pub fn clear_calls(&self) {
        self.calls.lock().expect("stub invoker calls lock poisoned").clear();
    }
}

impl OperationInvoker for StubInvoker {
    fn invoke<'a>(
        &'a self,
        ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        let recorded = RecordedCall {
            operation: call.operation.clone(),
            subject: ctx.authenticated_subject().map(str::to_owned),
            payload: call.payload.clone(),
        };
        self.calls.lock().expect("stub invoker calls lock poisoned").push(recorded);
        let output = match &self.responder {
            Some(responder) => responder(ctx, &call),
            None => self.fixed.clone(),
        };
        Box::pin(async move { Ok(output) })
    }
}
