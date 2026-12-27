//! Route-scoped error recovery handle.

use std::sync::Arc;

use crate::interceptor::ErrorRecoverer;

/// Route-scoped error recoverer attached to a [`crate::route_policies::RoutePolicy`].
///
/// The handle keeps the policy cloneable and `Debug` without exposing the
/// recoverer's internals; it is consulted before pipeline-global recoverers.
pub struct RouteRecoverer {
    inner: Arc<dyn ErrorRecoverer>,
}

impl RouteRecoverer {
    /// Wraps a recoverer for route-level error handling.
    pub(crate) fn new(inner: Arc<dyn ErrorRecoverer>) -> Self {
        Self { inner }
    }

    /// Returns the underlying recoverer.
    pub(crate) fn inner(&self) -> &Arc<dyn ErrorRecoverer> {
        &self.inner
    }
}

impl Clone for RouteRecoverer {
    fn clone(&self) -> Self {
        Self { inner: Arc::clone(&self.inner) }
    }
}

impl core::fmt::Debug for RouteRecoverer {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.debug_struct("RouteRecoverer").finish_non_exhaustive()
    }
}
