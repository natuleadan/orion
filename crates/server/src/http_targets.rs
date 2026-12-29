//! Bundled targets for one accepted HTTP connection.

use std::sync::Arc;

use orion_contracts::{CancellationToken, OperationInvoker, PeerCredentials};

use crate::pipeline::Pipeline;

use orion_mux::mux::ProtocolMux;
use crate::route_policies::RoutePolicies;

#[derive(Clone)]
pub(crate) struct ConnectionTargets {
    pub(crate) mux: Arc<ProtocolMux>,
    pub(crate) invoker: Arc<dyn OperationInvoker>,
    pub(crate) factory: Arc<dyn Fn() -> Pipeline + Send + Sync>,
    pub(crate) admission: Option<crate::admission::ConnectionAdmission>,
    pub(crate) policies: Arc<RoutePolicies>,
    pub(crate) cancellation: CancellationToken,
    pub(crate) hooks: Option<std::sync::Arc<orion_runtime::HookRegistry>>,
    pub(crate) transport_security: crate::http_version::TransportSecurity,
    pub(crate) peer_credentials: Option<PeerCredentials>,
}
