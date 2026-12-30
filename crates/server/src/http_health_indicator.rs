//! Upstream HTTP dependency [`HealthProbe`] backed by [`orion_client::OutboundHttpClient`].

use std::sync::Arc;

use orion_client::{OutboundHttpClient, OutboundVerb, RequestDescriptor};
use orion_contracts::{BoxFuture, DomainError, HealthProbe, PoolHealth, PoolHealthState};

/// HTTP verb used by [`HttpHealthIndicator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum HealthProbeMethod {
    /// Lightweight `HEAD` probe (default).
    #[default]
    Head,
    /// `GET` probe for upstreams that do not support `HEAD`.
    Get,
}

/// [`HealthProbe`] checking an upstream HTTP endpoint via [`OutboundHttpClient`]
/// (inheriting Orion's SSRF policy, DNS pinning, TLS, and redirect controls).
#[derive(Debug, Clone)]
pub struct HttpHealthIndicator {
    name: &'static str,
    url: String,
    client: Arc<OutboundHttpClient>,
    method: HealthProbeMethod,
    min_status: u16,
    max_status: u16,
}

impl HttpHealthIndicator {
    /// Creates an indicator probing `url` with `HEAD` and expecting `200..=299`.
    #[must_use]
    pub fn new(name: &'static str, url: impl Into<String>, client: Arc<OutboundHttpClient>) -> Self {
        Self {
            name,
            url: url.into(),
            client,
            method: HealthProbeMethod::Head,
            min_status: 200,
            max_status: 299,
        }
    }

    /// Selects `HEAD` or `GET` for the upstream probe.
    #[must_use]
    pub const fn with_method(mut self, method: HealthProbeMethod) -> Self {
        self.method = method;
        self
    }

    /// Overrides the inclusive healthy HTTP status code range (default `200..=299`).
    #[must_use]
    pub const fn with_expected_status_range(mut self, min: u16, max: u16) -> Self {
        self.min_status = min;
        self.max_status = max;
        self
    }
    /// Returns the indicator name.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.name
    }
}

impl HealthProbe for HttpHealthIndicator {
    fn health(&self) -> BoxFuture<'_, Result<PoolHealth, DomainError>> {
        let verb = match self.method {
            HealthProbeMethod::Head => OutboundVerb::Head,
            HealthProbeMethod::Get => OutboundVerb::Get,
        };
        let descriptor = RequestDescriptor::new(verb, self.url.clone());
        let min_status = self.min_status;
        let max_status = self.max_status;
        Box::pin(async move {
            let state = match self.client.send_descriptor(&descriptor).await {
                Ok(resp) if resp.status >= min_status && resp.status <= max_status => {
                    PoolHealthState::Healthy
                }
                Ok(_) => PoolHealthState::Degraded,
                Err(_) => PoolHealthState::Saturated,
            };
            Ok(PoolHealth {
                state,
                utilization_pct: if state == PoolHealthState::Healthy { 0 } else { 100 },
            })
        })
    }
}
