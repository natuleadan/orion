//! Request lifecycle hooks emitted around the real HTTP dispatch path.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use orion_contracts::{CancellationToken, DomainError, ErrorKind, OperationInvoker};
use orion_runtime::{HookRegistry, LifecycleHook};

use crate::http_dispatch::dispatch;
use crate::http_server::HttpRequest;
use crate::mux::ProtocolMux;
use crate::pipeline::Pipeline;
use crate::route_policies::RoutePolicies;

/// Emits request lifecycle hooks around the real dispatch path.
///
/// # Errors
///
/// Returns [`DomainError`] when dispatch rejects the request.
#[expect(clippy::too_many_arguments, reason = "mirrors the internal dispatch signature")]
pub async fn dispatch_with_hooks(
    mux: &ProtocolMux,
    invoker: &dyn OperationInvoker,
    factory: &(dyn Fn() -> Pipeline + Send + Sync),
    request: &HttpRequest,
    peer: SocketAddr,
    policies: &RoutePolicies,
    cancellation: &CancellationToken,
    hooks: Option<&HookRegistry>,
) -> Result<(u16, Vec<u8>, BTreeMap<String, String>), DomainError> {
    if let Some(hooks) = hooks {
        hooks.emit(LifecycleHook::OnRequestInit);
    }
    let result = dispatch(mux, invoker, factory, request, peer, policies, cancellation).await;
    if let Some(hooks) = hooks {
        match &result {
            Ok(_) => {}
            Err(error) if error.kind() == ErrorKind::Forbidden => {
                hooks.emit(LifecycleHook::OnGuardDenied);
            }
            Err(_) => {
                hooks.emit(LifecycleHook::OnError);
            }
        }
        hooks.emit(LifecycleHook::OnRequestDestroy);
    }
    result
}

/// Guard decision: `Allow` continues, `Deny` cuts with `403` before
/// interceptors, `Fail` notifies `OnError`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum GuardOutcome {
    /// Request may continue.
    Allow,
    /// Guard denied with a stable code.
    Deny {
        /// Stable denial code.
        code: &'static str,
    },
    /// Guard or downstream step failed.
    Fail(ErrorKind),
}

impl GuardOutcome {
    /// Maps a guard/pipeline `Result` to a decision (`Forbidden` → `Deny`).
    #[must_use]
    pub fn from_result<T>(result: Result<T, DomainError>) -> Self {
        match result {
            Ok(_) => Self::Allow,
            Err(error) if error.kind() == ErrorKind::Forbidden => Self::Deny {
                code: error.code(),
            },
            Err(error) => Self::Fail(error.kind()),
        }
    }
}

/// First-winner error filter chain (`route → group → global → default`).
#[derive(Debug, Clone, Copy, Default)]
pub struct ErrorRecoveryChain {
    route: Option<u16>,
    group: Option<u16>,
    global: Option<u16>,
    default: Option<u16>,
}

impl ErrorRecoveryChain {
    /// Creates an empty chain (no overrides).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the route-level override.
    #[must_use]
    pub fn with_route(mut self, status: u16) -> Self {
        self.route = Some(status);
        self
    }

    /// Sets the group-level override.
    #[must_use]
    pub fn with_group(mut self, status: u16) -> Self {
        self.group = Some(status);
        self
    }

    /// Sets the global override.
    #[must_use]
    pub fn with_global(mut self, status: u16) -> Self {
        self.global = Some(status);
        self
    }

    /// Sets the default override.
    #[must_use]
    pub fn with_default(mut self, status: u16) -> Self {
        self.default = Some(status);
        self
    }

    /// Resolves the first winner (`route → group → global → default`).
    #[must_use]
    pub fn resolve(&self, fallback: u16) -> u16 {
        self.route
            .or(self.group)
            .or(self.global)
            .or(self.default)
            .unwrap_or(fallback)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_outcome_splits_deny_from_fail() {
        assert_eq!(GuardOutcome::from_result::<()>(Ok(())), GuardOutcome::Allow);
        let deny = GuardOutcome::from_result::<()>(Err(DomainError::new(
            ErrorKind::Forbidden,
            "GUARD_DENY",
            "denied",
        )));
        assert!(matches!(deny, GuardOutcome::Deny { .. }));
        let fail = GuardOutcome::from_result::<()>(Err(DomainError::new(
            ErrorKind::Internal,
            "BOOM",
            "failed",
        )));
        assert!(matches!(fail, GuardOutcome::Fail(_)));
    }

    #[test]
    fn error_chain_prefers_route_over_group_global_default() {
        let chain = ErrorRecoveryChain::new()
            .with_route(400)
            .with_group(401)
            .with_global(402)
            .with_default(500);
        assert_eq!(chain.resolve(503), 400);
        let chain = ErrorRecoveryChain::new().with_group(401).with_default(500);
        assert_eq!(chain.resolve(503), 401);
        let chain = ErrorRecoveryChain::new().with_default(500);
        assert_eq!(chain.resolve(503), 500);
        let chain = ErrorRecoveryChain::new();
        assert_eq!(chain.resolve(503), 503);
    }
}
