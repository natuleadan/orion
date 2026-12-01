//! Request lifecycle hooks emitted around the real HTTP dispatch path.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use orion_contracts::{CancellationToken, DomainError, OperationInvoker};
use orion_runtime::{HookRegistry, LifecycleHook};

use crate::http_server::{HttpRequest, dispatch};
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
        if result.is_err() {
            hooks.emit(LifecycleHook::OnError);
        }
        hooks.emit(LifecycleHook::OnRequestDestroy);
    }
    result
}
