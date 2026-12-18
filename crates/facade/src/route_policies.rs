//! Optional route policies assembled by the composition root.

use std::collections::BTreeMap;
use orion_security::TrustedCidrs;

use orion_contracts::SchemaDescriptor;
use orion_security::CorsPolicy;
#[cfg(feature = "rest")]
use orion_transport_rest::error::TimeoutStatus;
#[cfg(feature = "rest")]
use orion_transport_rest::redirect::RedirectTable;
#[cfg(feature = "resilience")]
pub(crate) use crate::health_probes::RegisteredHealthProbes;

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

/// Shared streaming invoker handle carried across listener connection targets.
#[derive(Clone)]
pub(crate) struct StreamingInvokerSlot(
    pub(crate) std::sync::Arc<dyn orion_contracts::StreamingOperationInvoker>,
);

impl std::fmt::Debug for StreamingInvokerSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("StreamingInvokerSlot").field(&"..").finish()
    }
}

/// Shared fallback handler handle carried across listener policies.
pub(crate) struct HandlerSlot<T: ?Sized>(pub(crate) std::sync::Arc<T>);

impl<T: ?Sized> Clone for HandlerSlot<T> {
    fn clone(&self) -> Self {
        Self(std::sync::Arc::clone(&self.0))
    }
}

impl<T: ?Sized> core::fmt::Debug for HandlerSlot<T> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.debug_tuple("HandlerSlot").field(&"..").finish()
    }
}

/// Handler consulted when no route matches a request.
#[cfg(feature = "rest")]
pub type NotFoundHandlerFn =
    dyn Fn(&crate::HttpRequest) -> (u16, Vec<u8>, BTreeMap<String, String>) + Send + Sync;

/// Handler consulted when a path matches but its method does not.
#[cfg(feature = "rest")]
pub type MethodNotAllowedHandlerFn =
    dyn Fn(&crate::HttpRequest, &str) -> (u16, Vec<u8>, BTreeMap<String, String>) + Send + Sync;

/// Opt-in metrics surfaces recorded at dispatch (status/duration/RED).
#[derive(Debug, Clone, Copy, Default)] pub(crate) struct MetricsOptIns {
    pub(crate) status: bool, pub(crate) duration: bool, pub(crate) red: bool,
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
    /// Trusted proxy CIDRs allowed to set `X-Forwarded-For` (empty = none trusted).
    pub(crate) trusted_proxies: Vec<String>,
    /// Access-log runtime emitted after dispatched responses.
    #[cfg(feature = "resilience")]
    pub(crate) access_log: Option<crate::access_log::AccessLogRuntime>,
    /// Span exporter receiving one automatic server span per dispatched request.
    #[cfg(feature = "resilience")]
    pub(crate) span_exporter: Option<crate::server_span::SpanRuntime>,
    /// Opt-in metrics surfaces recorded at dispatch (status/duration/RED).
    pub(crate) metrics_opt_ins: MetricsOptIns,
    /// Effective RED gate for dispatch sites: any metrics surface configured.
    pub(crate) red_metrics: bool,
    /// Whether gzip response compression is negotiated (opt-in).
    pub(crate) response_compression: bool,
    /// Optional runtime switch pausing TCP acceptance across clones.
    pub(crate) accept_control: Option<std::sync::Arc<crate::tcp_accept::AcceptControl>>,
    /// Per-socket options applied to every accepted TCP connection (opt-in).
    pub(crate) tcp_accept_options: crate::tcp_accept::TcpAcceptOptions,
    /// Compression effort level used when response compression is active.
    pub(crate) compression_level: orion_codec::CompressionLevel,
    /// Registered health indicators evaluated on public probe endpoints when non-empty.
    #[cfg(feature = "resilience")]
    pub(crate) health_probes: RegisteredHealthProbes,
    /// Optional live-reloaded trusted proxy CIDR override shared with `FlagGateGuard`.
    pub(crate) live_trusted_proxies: Option<std::sync::Arc<std::sync::RwLock<Vec<String>>>>,
    /// Configured phase timeouts enforced by socket read/write and request execution.
    pub(crate) timeouts: crate::server_config::ServerTimeouts,
    /// Wire read limits for the HTTP/1 head (opt-in; defaults match current bounds).
    pub(crate) http_limits: crate::server_config::HttpLimits,
    /// Per-request isolation profile (default `Isolated`).
    pub(crate) dispatch_profile: crate::server_config::DispatchProfile,
    /// Response header name casing policy.
    pub(crate) header_case: crate::server_config::HeaderCasePolicy,
    /// Opt-in persistent HTTP/1.x connection lifetime cap.
    pub(crate) connection_lifetime: crate::server_config::ConnectionLifetime,
    /// Explicit HTTP/2 frame, flow-control and keep-alive settings (`h2c` and TLS `h2`).
    pub(crate) h2_settings: crate::h2_settings::H2Settings,
    /// Shared live Server-Sent Events hub (`GET` streaming + replay + channel caps).
    #[cfg(feature = "rest-formats")]
    pub(crate) sse_hub: Option<std::sync::Arc<crate::sse_hub::SseHub>>,
    /// REST version, media-type negotiation, and built-in format policy.
    #[cfg(feature = "rest-formats")]
    pub(crate) formats_policy: crate::formats_policy::FormatsPolicy,
    /// Declarative redirects applied before REST dispatch.
    #[cfg(feature = "rest")]
    pub(crate) redirects: RedirectTable,
    /// Optional additive streaming operation invoker (`O(1)` chunked HTTP/1.1 egress).
    pub(crate) streaming_invoker: Option<StreamingInvokerSlot>,
    /// Cloud-native probe state served on `/startupz`, `/livez`, `/readyz` when set.
    pub(crate) kube_probes: Option<std::sync::Arc<crate::probe_state::KubeProbeState>>,
    /// Adaptive load-shedding gate consulted before dispatch when set.
    pub(crate) load_shedder: Option<std::sync::Arc<crate::load_shedder::PressureShedderGate>>,
    /// Path prefixes exempt from the transport request timeout (long-lived
    /// streaming or upgrade routes declared by the consumer).
    pub(crate) timeout_exempt_paths: Vec<String>,
    /// Optional custom handler for requests matching no route.
    #[cfg(feature = "rest")]
    pub(crate) not_found_handler:
        Option<HandlerSlot<NotFoundHandlerFn>>,
    /// Optional custom handler for requests matching a path with a disallowed method.
    #[cfg(feature = "rest")]
    pub(crate) method_not_allowed_handler:
        Option<HandlerSlot<MethodNotAllowedHandlerFn>>,
}

/// Returns `true` when `peer` falls inside the configured trusted proxy CIDRs.
pub(crate) fn is_trusted_proxy(peer: std::net::IpAddr, proxies: &[String]) -> bool {
    if proxies.is_empty() { return false; }
    let refs: Vec<&str> = proxies.iter().map(String::as_str).collect();
    TrustedCidrs::try_from(refs.as_slice()).is_ok_and(|cidrs| cidrs.allows(peer))
}

pub(crate) fn effective_proxies(policies: &RoutePolicies) -> Vec<String> {
    if let Some(live) = &policies.live_trusted_proxies
        && let Ok(guard) = live.read()
    {
        return guard.clone();
    }
    policies.trusted_proxies.clone()
}

impl RoutePolicies {
    /// Creates policies with no auth, WebSocket gateway, or redirects.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the declarative redirect table applied before REST dispatch.
    #[cfg(feature = "rest")]
    #[must_use]
    pub fn with_redirects(mut self, redirects: RedirectTable) -> Self {
        self.redirects = redirects;
        self
    }

    /// Sets the per-socket options applied to every accepted TCP connection.
    #[must_use]
    pub fn with_tcp_accept_options(mut self, options: crate::tcp_accept::TcpAcceptOptions) -> Self {
        self.tcp_accept_options = options;
        self
    }
}

/// Whether CSRF double-submit verification applies to a route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum CsrfEnforcement {
    /// Verify double-submit tokens on mutating cookie-authenticated requests.
    #[default]
    Enforce,
    /// Skip CSRF verification (public webhooks, token-authenticated APIs).
    Disabled,
}

/// Per-route policy bundle resolved by longest-prefix match.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct RoutePolicy {
    /// CORS policy for this route (`None` = no CORS headers emitted).
    pub cors: Option<CorsPolicy>,
    /// CSRF enforcement for this route.
    pub csrf: CsrfEnforcement,
    /// Prebuilt `Content-Security-Policy` value (via `CspBuilder::build`).
    pub csp: Option<String>,
    /// Accepted credential kinds (`bearer`, `api_key`, `cookie`, `internal`); empty = any.
    pub auth_modes: Vec<String>,
    /// Per-route request body cap in bytes (overrides the pipeline default).
    pub max_bytes: Option<u64>,
    /// Per-route upstream timeout in milliseconds (overrides the pipeline default).
    ///
    /// `Some(0)` exempts the route from the pipeline budget (for long-lived
    /// WebSocket or streaming routes). The transport layer additionally
    /// exempts upgrade/SSE-shaped requests and prefixes declared via
    /// `AppBuilder::with_timeout_exempt_path`.
    pub timeout_ms: Option<u64>,
    /// Per-route JWT issuer (with secret rotation) applied before the global auth hook.
    #[cfg(feature = "auth")]
    pub jwt_issuer: Option<std::sync::Arc<orion_auth::TokenIssuer>>,
    /// Per-route breaker failure policy (overrides the pipeline default).
    #[cfg(feature = "resilience")]
    pub failure_policy: Option<orion_resilience::FailurePolicy>,
    /// Status emitted when `timeout_ms` elapses (`408` client, `504` upstream).
    #[cfg(feature = "rest")]
    pub timeout_status: TimeoutStatus,
    /// Required feature flag; requests 404 when the pipeline lacks it.
    pub flag_gate: Option<String>,
    /// Levelled error-status overrides for terminal post-outcome errors (opt-in).
    #[cfg(feature = "resilience")]
    pub error_chain: crate::request_hooks::ErrorRecoveryChain,
    /// Named guards resolved by the pipeline guard registry, in order.
    pub guards: &'static [&'static str],
    /// Schema validating the JSON request body before handler invocation.
    pub body_schema: Option<&'static SchemaDescriptor>,
    /// Schema validating the raw query string (`key=value&...` pairs,
    /// no percent-decoding) before handler invocation.
    pub query_schema: Option<&'static SchemaDescriptor>,
    /// Schema validating a form-url-encoded request body before
    /// handler invocation (applies only when the request declares a
    /// form content type).
    pub form_schema: Option<&'static SchemaDescriptor>,
    /// Schema projecting the JSON response on egress for the call role.
    ///
    /// When declared, dispatched/replayed/early-returned outputs are
    /// field-filtered by role before they leave the pipeline;
    /// undeclared or under-privileged fields never cross. Payloads
    /// that are not valid JSON fail closed.
    pub output_schema: Option<&'static SchemaDescriptor>,
    /// Maximum age in seconds for a dedicated MFA step-up token.
    pub mfa_step_up_max_age_secs: Option<u64>,
    /// Opt-in: answer `307` when only the trailing slash differs from this route.
    pub trailing_slash_redirect: bool,
}

impl RoutePolicy {
    /// Creates a policy with fail-closed CSRF and no other restrictions.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the CORS policy for the route.
    #[must_use]
    pub fn with_cors(mut self, cors: CorsPolicy) -> Self { self.cors = Some(cors); self }

    /// Sets CSRF enforcement for the route.
    #[must_use]
    pub fn with_csrf(mut self, csrf: CsrfEnforcement) -> Self { self.csrf = csrf; self }

    /// Sets the prebuilt `Content-Security-Policy` header value.
    #[must_use]
    pub fn with_csp(mut self, csp: &str) -> Self { self.csp = Some(String::from(csp)); self }

    /// Restricts the route to the given credential kinds.
    #[must_use]
    pub fn with_auth_modes(mut self, modes: &[&str]) -> Self { self.auth_modes = modes.iter().map(|mode| String::from(*mode)).collect(); self }

    /// Sets the per-route JWT issuer verification (rotation grace included).
    ///
    /// Note: MFA step-up (`mfa_step_up_max_age_secs`) still requires the
    /// global pipeline auth hook; a route JWT issuer alone does not satisfy
    /// the step-up check.
    #[cfg(feature = "auth")]
    #[must_use]
    pub fn with_jwt_issuer(mut self, issuer: std::sync::Arc<orion_auth::TokenIssuer>) -> Self {
        self.jwt_issuer = Some(issuer);
        self
    }

    /// Overrides the request body cap for the route.
    #[must_use]
    pub fn with_max_bytes(mut self, max_bytes: u64) -> Self { self.max_bytes = Some(max_bytes); self }

    /// Sets the levelled error-status chain for this route's group
    /// (only the route and group slots are read from a route policy).
    #[cfg(feature = "resilience")]
    #[must_use]
    pub fn with_error_chain(mut self, chain: crate::request_hooks::ErrorRecoveryChain) -> Self {
        self.error_chain = chain;
        self
    }

    /// Overrides the upstream timeout for the route.
    #[must_use]
    pub fn with_timeout_ms(mut self, timeout_ms: u64) -> Self { self.timeout_ms = Some(timeout_ms); self }

    /// Selects whether this route reports a timeout as `408` or `504`.
    #[cfg(feature = "rest")]
    #[must_use]
    pub const fn with_timeout_status(mut self, status: TimeoutStatus) -> Self {
        self.timeout_status = status;
        self
    }

    /// Returns the timeout error selected for this route.
    #[cfg(feature = "rest")]
    #[must_use]
    pub const fn timeout_error(&self) -> orion_transport_rest::RestError {
        self.timeout_status.to_rest_error()
    }

    /// Sets the breaker failure policy for this route.
    #[cfg(feature = "resilience")]
    #[must_use]
    pub fn with_failure_policy(mut self, policy: orion_resilience::FailurePolicy) -> Self {
        self.failure_policy = Some(policy);
        self
    }

    /// Sets the JSON body schema validated before the handler runs.
    #[must_use]
    pub const fn with_body_schema(mut self, schema: &'static SchemaDescriptor) -> Self {
        self.body_schema = Some(schema);
        self
    }

    /// Projects the JSON response through `schema` on egress.
    #[must_use]
    pub const fn with_output_schema(mut self, schema: &'static SchemaDescriptor) -> Self {
        self.output_schema = Some(schema);
        self
    }

    /// Validates the raw query string against `schema` before the handler.
    #[must_use]
    pub const fn with_query_schema(mut self, schema: &'static SchemaDescriptor) -> Self {
        self.query_schema = Some(schema);
        self
    }

    /// Validates form-url-encoded bodies against `schema` before the handler.
    #[must_use]
    pub const fn with_form_schema(mut self, schema: &'static SchemaDescriptor) -> Self {
        self.form_schema = Some(schema);
        self
    }

    /// Sets the named guards required by this route, in order.
    ///
    /// Guards declared on a group policy are inherited by every route
    /// bound to that group; there is no separate route-over-group
    /// composition.
    #[must_use]
    pub const fn with_guards(mut self, guards: &'static [&'static str]) -> Self {
        self.guards = guards;
        self
    }

    /// Requires the named feature flag for the route.
    #[must_use]
    pub fn with_flag_gate(mut self, gate: &str) -> Self {
        self.flag_gate = Some(String::from(gate));
        self
    }

    /// Requires a fresh MFA step-up token for the route.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_facade::route_policies::RoutePolicy;
    ///
    /// let policy = RoutePolicy::new().with_mfa_step_up_max_age_secs(300);
    /// assert_eq!(policy.mfa_step_up_max_age_secs, Some(300));
    /// ```
    #[must_use]
    pub fn with_mfa_step_up_max_age_secs(mut self, max_age_secs: u64) -> Self {
        self.mfa_step_up_max_age_secs = Some(max_age_secs);
        self
    }

    /// Enables the opt-in `307` trailing-slash redirect for this route.
    #[must_use]
    pub fn with_trailing_slash_redirect(mut self) -> Self { self.trailing_slash_redirect = true; self }
}

/// One registered route binding in a [`RouteTable`] inventory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteInventoryEntry {
    /// URL prefix the binding applies to.
    pub prefix: String,
    /// Policy group name the prefix resolves to.
    pub group: String,
}

/// Route table mapping URL prefixes to named policy groups.
#[derive(Debug, Clone, Default)]
pub struct RouteTable {
    groups: BTreeMap<String, RoutePolicy>,
    routes: Vec<(String, String)>,
}

#[path = "route_table_impl.rs"]
mod route_table_impl;

impl RouteTable {
    /// Creates an empty route table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

}

#[cfg(feature = "resilience")]
impl crate::pipeline::Pipeline {
    /// Returns the policy-binding inventory registered via `with_route_table`.
    ///
    /// Each entry binds a URL prefix to its policy group name.
    /// This inventory covers policy bindings only, not the mux
    /// route declarations: method and path template per declared
    /// HTTP route lives on `ProtocolMux::route_inventory`. Empty
    /// when no route table was attached. The inventory is data
    /// only: serving it (for example as a diagnostics endpoint)
    /// is the composition's decision.
    #[must_use]
    pub fn route_inventory(&self) -> Vec<RouteInventoryEntry> {
        self.route_table.as_ref().map_or_else(Vec::new, RouteTable::inventory)
    }
}

#[cfg(all(test, feature = "rest"))]
mod tests {
    use super::{RoutePolicy, RouteTable, TimeoutStatus};

    #[test]
    fn per_route_timeout_keeps_408_and_504_distinct() {
        let request = RoutePolicy::new()
            .with_timeout_ms(2_000)
            .with_timeout_status(TimeoutStatus::RequestTimeout);
        assert_eq!(request.timeout_ms, Some(2_000));
        assert_eq!(request.timeout_error().status_code(), 408);
        let gateway = RoutePolicy::new().with_timeout_ms(120_000);
        assert_eq!(gateway.timeout_status, TimeoutStatus::GatewayTimeout);
        assert_eq!(gateway.timeout_error().status_code(), 504);
        let table = RouteTable::new()
            .group("price", request)
            .route("/price", "price");
        let (_, policy) = table.policy_for("/price/current").expect("group");
        assert_eq!(policy.timeout_error().status_code(), 408);
    }
    #[test]
    fn route_table_lists_routes_groups_and_inventory() {
        let table = RouteTable::new()
            .group("api", RoutePolicy::new())
            .group("web", RoutePolicy::new())
            .route("/api/orders", "api")
            .route("/web/home", "web")
            .route("/api/users", "api");

        assert_eq!(
            table.routes(),
            [
                (String::from("/api/orders"), String::from("api")),
                (String::from("/web/home"), String::from("web")),
                (String::from("/api/users"), String::from("api")),
            ]
        );
        assert_eq!(table.group_names(), vec!["api", "web"]);
        assert_eq!(
            table.inventory(),
            vec![
                super::RouteInventoryEntry { prefix: String::from("/api/orders"), group: String::from("api") },
                super::RouteInventoryEntry { prefix: String::from("/web/home"), group: String::from("web") },
                super::RouteInventoryEntry { prefix: String::from("/api/users"), group: String::from("api") },
            ]
        );
    }
    #[cfg(feature = "resilience")]
    #[test]
    fn pipeline_route_inventory_reflects_the_attached_table() {
        let table = RouteTable::new()
            .group("api", RoutePolicy::new())
            .route("/api/orders", "api")
            .route("/api/users", "api")
            .route("/web/home", "api");
        let pipeline = crate::pipeline::Pipeline::new().with_route_table(table);
        assert_eq!(pipeline.route_inventory().len(), 3);
        assert_eq!(crate::pipeline::Pipeline::new().route_inventory().len(), 0);
    }
}
