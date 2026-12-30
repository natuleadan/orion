//! Lazy managed-service boot and shutdown for [`super::ServerlessApp`].

use std::sync::Arc;

use orion_contracts::{CallContext, CancellationToken, CorrelationId, ProjectionRole, ReadConsistency, TenantScope, Uuid};

use super::ServerlessApp;

impl ServerlessApp {
    /// Boots startup hooks and managed services exactly once (first modelled request).
    /// A failed boot is not cached: the next request retries.
    pub(crate) async fn boot_services_once(&self) -> Result<(), String> {
        if self.services.is_none() && self.hooks.is_none() {
            return Ok(());
        }
        let mut slot = self.services_boot.lock().await;
        if matches!(&*slot, Some(Ok(()))) {
            return Ok(());
        }
        *slot = None;
        if let Some(hooks) = &self.hooks
            && !self.startup_hooks_emitted.swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            let clock = orion_runtime::SystemClock::new();
            for hook in &orion_runtime::PRE_READY_STARTUP_HOOKS {
                let _report = hooks.emit_isolated(hook, hooks.shutdown_timeout_ms(), &clock);
            }
        }
        let result = if let Some(registry) = &self.services {
            let ctx = CallContext::new(TenantScope::Global, CorrelationId::new(Uuid::from_bytes([5; 16])), CancellationToken::new(), ReadConsistency::Primary, ProjectionRole::Public);
            match registry.activate_all(&ctx).await {
                Ok(()) => {
                    if let Some(state) = &self.policies.app_state {
                        for service in registry.services() { state.set(format!("service:{}", service.name()), Arc::clone(&service)); }
                    }
                    Ok(())
                }
                Err(error) => Err(String::from(error.code())),
            }
        } else {
            Ok(())
        };
        *slot = Some(result.clone());
        result
    }

    /// Runs orderly shutdown: deactivates managed services and emits the isolated
    /// lifecycle teardown hooks (`PreShutdown` through `ShutdownComplete`) once.
    pub async fn shutdown(&self) {
        self.deactivate_services().await;
        if let Some(hooks) = &self.hooks
            && !self.shutdown_hooks_emitted.swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            let _report = hooks.shutdown_isolated_with_error(
                hooks.shutdown_timeout_ms(),
                &orion_runtime::SystemClock::new(),
                None,
            );
        }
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
