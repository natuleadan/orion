//! Shared guard and breaker-observer composition setters for [`super::AppBuilder`].

use std::sync::Arc;

use super::AppBuilder;

impl AppBuilder {
    /// Shares one policy-guard set across every pipeline the factory builds.
    ///
    /// The bundle is installed per listener: all connections served from this
    /// composition observe the same rate-limit, breaker, idempotency and
    /// brute-force state instead of resetting it on every request.
    #[must_use]
    pub fn with_shared_guards(mut self, guards: crate::shared::SharedGuards) -> Self {
        self.shared_guards = guards;
        self
    }

    /// Attaches a breaker observer to every pipeline the factory builds.
    #[must_use]
    pub fn with_breaker_observer(
        mut self,
        observer: Arc<dyn orion_resilience::BreakerObserver>,
    ) -> Self {
        self.breaker_observer = Some(observer);
        self
    }

    /// Selects whether inbound HTTP headers populate `OperationCall::metadata`.
    #[must_use]
    pub const fn with_call_metadata_mode(
        mut self,
        mode: crate::metadata_mode::CallMetadataMode,
    ) -> Self {
        self.call_metadata_mode = mode;
        self
    }

    /// Selects whether new requests on open keep-alive sockets return `503` once shutdown starts.
    #[must_use]
    pub const fn with_closing_behavior(
        mut self,
        behavior: crate::server_config::ClosingBehavior,
    ) -> Self {
        self.closing_behavior = behavior;
        self
    }
}
