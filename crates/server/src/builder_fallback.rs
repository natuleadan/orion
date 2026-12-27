//! `AppBuilder` registration for HTTP fallback handlers.
//!
//! Available with features `resilience` and `rest` (the builder
//! itself requires `resilience`); handlers apply to socket-served
//! apps whose mux registers routes, not to adapter-less invoker
//! fallthrough or serverless dispatch.

use std::sync::Arc;

use crate::builder::AppBuilder;
use crate::route_policies::HandlerSlot;

impl AppBuilder {
    /// Registers the handler consulted when no route matches a request.
    ///
    /// Socket-served apps with mux-registered routes only;
    /// adapter-less invoker fallthrough and serverless dispatch are
    /// not intercepted.
    #[must_use]
    pub fn with_not_found_handler(
        mut self,
        handler: Arc<crate::route_policies::NotFoundHandlerFn>,
    ) -> Self {
        self.not_found_handler = Some(HandlerSlot(handler));
        self
    }

    /// Registers the handler consulted when a path matches but its method does not.
    ///
    /// Socket-served apps with mux-registered routes only; CORS
    /// preflight denials and domain method errors are not routed here.
    #[must_use]
    pub fn with_method_not_allowed_handler(
        mut self,
        handler: Arc<crate::route_policies::MethodNotAllowedHandlerFn>,
    ) -> Self {
        self.method_not_allowed_handler = Some(HandlerSlot(handler));
        self
    }
}
