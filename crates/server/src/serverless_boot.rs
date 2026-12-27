//! Lazy managed-service boot and shutdown for [`super::ServerlessApp`].

use std::sync::Arc;

use orion_contracts::{CallContext, CancellationToken, CorrelationId, ProjectionRole, ReadConsistency, TenantScope, Uuid};

use super::ServerlessApp;

impl ServerlessApp {
    /// Boots managed services exactly once (first modelled request).
    /// A failed boot is not cached: the next request retries.
    pub(super) async fn boot_services_once(&self) -> Result<(), String> {
        let Some(registry) = &self.services else {
            return Ok(());
        };
        let mut slot = self.services_boot.lock().await;
        if matches!(&*slot, Some(Ok(()))) {
            return Ok(());
        }
        *slot = None;
        let ctx = CallContext::new(TenantScope::Global, CorrelationId::new(Uuid::from_bytes([5; 16])), CancellationToken::new(), ReadConsistency::Primary, ProjectionRole::Public);
        let result = match registry.activate_all(&ctx).await {
            Ok(()) => {
                if let Some(state) = &self.policies.app_state {
                    for service in registry.services() { state.set(format!("service:{}", service.name()), Arc::clone(&service)); }
                }
                Ok(())
            }
            Err(error) => Err(String::from(error.code())),
        };
        *slot = Some(result.clone());
        result
    }

    /// Shuts managed services down (once, after a successful boot) and
    /// removes their published state-bag entries.
    pub async fn deactivate_services(&self) {
        let was_booted = {
            let mut slot = self.services_boot.lock().await;
            let was_booted = matches!(&*slot, Some(Ok(())));
            *slot = None;
            was_booted
        };
        if was_booted
            && let Some(registry) = &self.services
        {
            let ctx = CallContext::new(TenantScope::Global, CorrelationId::new(Uuid::from_bytes([6; 16])), CancellationToken::new(), ReadConsistency::Primary, ProjectionRole::Public);
            let _ignored = registry.deactivate_all(&ctx).await;
            if let Some(state) = &self.policies.app_state {
                for name in registry.names() { state.delete(&format!("service:{name}")); }
            }
        }
    }

    /// Trusts loopback peers as proxies.
    #[must_use]
    pub const fn trust_loopback(mut self) -> Self {
        self.policies.proxy_trust = self.policies.proxy_trust.with_flag(crate::proxy_trust::ProxyTrustConfig::LOOPBACK);
        self
    }

    /// Trusts RFC 1918 / unique-local peers as proxies.
    #[must_use]
    pub const fn trust_private_networks(mut self) -> Self {
        self.policies.proxy_trust = self.policies.proxy_trust.with_flag(crate::proxy_trust::ProxyTrustConfig::PRIVATE);
        self
    }

    /// Trusts link-local peers as proxies.
    #[must_use]
    pub const fn trust_link_local(mut self) -> Self {
        self.policies.proxy_trust = self.policies.proxy_trust.with_flag(crate::proxy_trust::ProxyTrustConfig::LINK_LOCAL);
        self
    }
}
