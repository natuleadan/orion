//! Opt-in call layers around the whole pipeline invocation.

use std::collections::BTreeMap;
use std::sync::Arc;

use orion_contracts::{BoxFuture, CallContext, DomainError, OperationOutput};

use super::Pipeline;

/// Hook executed before ingress and after the final pipeline outcome.
///
/// Layers are registered globally on a [`Pipeline`]; route-scoped
/// around-handler behavior belongs to `InvocationInterceptor`. `before`
/// runs in registration order and may short-circuit with an output or an
/// error; `after` runs in reverse order for every entered layer, sees the
/// translated outcome, and may rewrite it before idempotency persistence
/// and response finishing. Both methods are cancel-aware and panic-contained
/// by the pipeline.
///
/// # Examples
///
/// ```
/// use std::collections::BTreeMap;
/// use orion_contracts::{BoxFuture, CallContext, DomainError, OperationOutput};
/// use orion_server::pipeline::CallLayer;
///
/// #[derive(Debug)]
/// struct TraceLayer;
///
/// impl CallLayer for TraceLayer {
///     fn before<'a>(
///         &'a self,
///         _ctx: &'a CallContext,
///         _headers: &'a BTreeMap<String, String>,
///     ) -> BoxFuture<'a, Result<Option<OperationOutput>, DomainError>> {
///         Box::pin(async { Ok(None) })
///     }
/// }
/// ```
pub trait CallLayer: Send + Sync {
    /// Inspects a request before ingress; `Ok(Some(output))` short-circuits it.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] to abort dispatch before any pipeline stage.
    fn before<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _headers: &'a BTreeMap<String, String>,
    ) -> BoxFuture<'a, Result<Option<OperationOutput>, DomainError>> {
        Box::pin(async { Ok(None) })
    }

    /// Observes or rewrites the translated outcome before idempotency persistence.
    fn after<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _outcome: &'a mut Result<OperationOutput, DomainError>,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }
}

impl Pipeline {
    /// Registers one opt-in call layer; layers execute from outermost to innermost.
    #[must_use]
    pub fn with_call_layer(mut self, layer: Arc<dyn CallLayer>) -> Self {
        self.call_layers.push(layer);
        self
    }

    pub(super) async fn run_layers_before(
        &self,
        ctx: &CallContext,
        headers: &BTreeMap<String, String>,
    ) -> Result<Option<OperationOutput>, DomainError> {
        for (index, layer) in self.call_layers.iter().enumerate() {
            let result = super::panic_guard::catch_future_labeled(
                "call-layer-before",
                self.panic_sink(),
                || layer.before(ctx, headers),
            )
            .await;
            match result {
                Ok(Ok(None)) => {}
                Ok(Ok(Some(output))) => {
                    let mut outcome = Ok(output);
                    self.run_layers_after_entered(index + 1, ctx, &mut outcome).await;
                    return outcome.map(Some);
                }
                Ok(Err(error)) => {
                    let mut outcome = Err(error);
                    self.run_layers_after_entered(index + 1, ctx, &mut outcome).await;
                    return outcome.map(|_| None);
                }
                Err(error) => {
                    let mut outcome = Err(error);
                    self.run_layers_after_entered(index + 1, ctx, &mut outcome).await;
                    return outcome.map(|_| None);
                }
            }
        }
        Ok(None)
    }

    pub(super) async fn run_layers_after(
        &self,
        ctx: &CallContext,
        outcome: &mut Result<OperationOutput, DomainError>,
    ) {
        self.run_layers_after_entered(self.call_layers.len(), ctx, outcome).await;
    }

    async fn run_layers_after_entered(
        &self,
        entered: usize,
        ctx: &CallContext,
        outcome: &mut Result<OperationOutput, DomainError>,
    ) {
        if ctx.cancellation().is_cancelled() {
            return;
        }
        for layer in self.call_layers[..entered].iter().rev() {
            if let Err(error) = super::panic_guard::catch_future_labeled(
                "call-layer-after",
                self.panic_sink(),
                || layer.after(ctx, outcome),
            )
            .await
            {
                *outcome = Err(error);
                break;
            }
        }
    }
}
