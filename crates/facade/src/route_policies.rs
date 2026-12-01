//! Optional route policies assembled by the composition root.

/// HTTPS enforcement policy for the public HTTP listener.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HttpsPolicy {
    /// Plain HTTP is accepted.
    #[default]
    Optional,
    /// Plain HTTP is redirected to HTTPS with `308`.
    Required,
}

/// Auth and WebSocket upgrade policies applied before ordinary dispatch.
#[derive(Debug, Default, Clone)]
#[non_exhaustive]
pub struct RoutePolicies {
    /// Authenticated router enforced before format dispatch.
    #[cfg(feature = "auth")]
    pub(crate) auth: Option<std::sync::Arc<orion_auth::AuthRouter>>,
    /// WebSocket upgrade gateway enforced before format dispatch.
    #[cfg(feature = "wss")]
    pub(crate) wss: Option<std::sync::Arc<crate::wss_gateway::WssGateway>>,
    /// HTTPS enforcement for the public listener.
    pub(crate) https_policy: HttpsPolicy,
}
