//! Opt-in custom handlers for unmatched routes in [`super::HttpPipeline`].
//!
//! Handlers fire only on router resolution misses (no path match, or
//! path match with a disallowed method), never for domain errors from
//! a matched handler. Without handlers, the default error rendering
//! is unchanged. HEAD on a GET route resolves as head-fallback,
//! so neither custom handler fires for it (the default rendering
//! applies); OPTIONS on an existing path resolves as not-found
//! and reaches the not-found handler.

use std::sync::Arc;

use super::{HttpPipeline, HttpRequest, HttpResponse};
use crate::error::RestError;
use crate::router::RouteResolution;

/// Handler consulted when no route matches a request.
pub(crate) type NotFoundHandlerFn = dyn Fn(&HttpRequest) -> HttpResponse + Send + Sync;

/// Handler consulted when a path matches but its method does not.
pub(crate) type MethodNotAllowedHandlerFn = dyn Fn(&HttpRequest, &str) -> HttpResponse + Send + Sync;

/// Shared fallback handler handle carried by the pipeline.
pub(crate) struct FallbackSlot<T: ?Sized>(pub(crate) Arc<T>);

impl<T: ?Sized> Clone for FallbackSlot<T> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<T: ?Sized> std::fmt::Debug for FallbackSlot<T> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_tuple("FallbackSlot").field(&"..").finish()
    }
}

impl HttpPipeline {
    /// Registers the handler consulted when no route matches the path.
    ///
    /// # Panics
    /// Handler panics propagate to the caller of `handle`.
    #[must_use]
    pub fn with_not_found_handler(
        mut self,
        handler: Arc<NotFoundHandlerFn>,
    ) -> Self {
        self.not_found_handler = Some(FallbackSlot(handler));
        self
    }

    /// Registers the handler consulted when the path matches but the
    /// method does not. The handler receives the sorted `Allow` value;
    /// its response keeps that header when it does not set one.
    ///
    /// # Panics
    /// Handler panics propagate to the caller of `handle`.
    #[must_use]
    pub fn with_method_not_allowed_handler(
        mut self,
        handler: Arc<MethodNotAllowedHandlerFn>,
    ) -> Self {
        self.method_not_allowed_handler = Some(FallbackSlot(handler));
        self
    }

    pub(crate) fn fallback_response(&self, request: &HttpRequest, canonical: &str) -> HttpResponse {
        let target = if request.query().is_empty() {
            String::from(request.path())
        } else {
            format!("{}?{}", request.path(), request.query())
        };
        let resolution = self.router.resolve(request.method().as_str(), &target);
        let _ = canonical;
        if let RouteResolution::MethodNotAllowed { allow } = &resolution
            && let Some(slot) = &self.method_not_allowed_handler
        {
            let mut response = (slot.0)(request, allow);
            if response.header("allow").is_none() {
                response.push_header("allow", allow);
            }
            return response;
        }
        if let RouteResolution::TrailingSlashRedirect { location } = &resolution {
            let mut response = HttpResponse::new(307);
            response.push_header("Location", location);
            response.push_header("Cache-Control", "no-store");
            return response;
        }
        if matches!(resolution, RouteResolution::NotFound)
            && let Some(slot) = &self.not_found_handler
        {
            return (slot.0)(request);
        }
        if matches!(resolution, RouteResolution::BadRequest) {
            return Self::error_response_for(request, &RestError::BadRequest("invalid path parameter encoding"));
        }
        Self::error_response_for(request, &RestError::NotFound)
    }
}
