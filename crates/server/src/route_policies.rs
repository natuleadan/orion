//! Optional route policies assembled by the composition root.

#[path = "telemetry_gate.rs"]
mod telemetry_gate;
pub use telemetry_gate::TelemetryGate;
#[cfg(feature = "resilience")]
pub(crate) use telemetry_gate::TelemetryOptIns;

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

/// Which `WWW-Authenticate` scheme finish sites emit on 401 responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum AuthChallengeMode {
    /// A `Basic` challenge only when the request actually
    /// presented Basic credentials (default).
    #[default]
    PresentedBasicOnly,
    /// Always challenge with `Bearer realm="..."` on 401.
    BearerRealm,
    /// Always challenge with `ApiKey realm="..."` on 401 (nonstandard
    /// scheme name kept for parity with existing API-key deployments).
    ApiKeyRealm,
}

/// How the effective `x-request-id` is derived at ingress.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum RequestIdMode {
    /// Honor the client header after sanitization, with the
    /// deterministic fallback (default).
    #[default]
    HonorClient,
    /// Accept only trimmed visible-ASCII ids of at most 128 bytes; otherwise
    /// mint one and write it back at ingress. Honoring a valid client id
    /// still permits correlation fixation, bounded by charset and length.
    Strict,
}

/// Response-writer defaults: optional `Server` header value and
/// suppression of the writer's default `Date`/`Content-Type`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct WriterPolicy {
    pub(crate) server_header: Option<String>,
    pub(crate) no_default_date: bool,
    pub(crate) no_default_content_type: bool, pub(crate) suppress_default_security_headers: bool,
}

/// Consumer response encoder: plain body to compressed bytes, or `None` to decline.
pub type CodingEncoderFn = std::sync::Arc<dyn Fn(&[u8]) -> Option<Vec<u8>> + Send + Sync>;

/// Registered response encoders by coding token (shared, cheap clone).
#[derive(Clone, Default)] pub(crate) struct CodingEncoders(pub std::sync::Arc<[(String, CodingEncoderFn)]>);
impl CodingEncoders { pub(crate) fn from_vec(entries: Vec<(String, CodingEncoderFn)>) -> Self { Self(std::sync::Arc::from(entries)) } }

impl core::fmt::Debug for CodingEncoders {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { f.debug_list().entries(self.0.iter().map(|(token, _)| token)).finish() }
}

/// Owned extra `WWW-Authenticate` parameters (see auth extras).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct ChallengeExtrasOwned {
    pub(crate) error_description: Option<String>, pub(crate) error_uri: Option<String>, pub(crate) scope: Option<String>, pub(crate) additional_schemes: Vec<String>,
}

/// Per-request dispatch policies assembled from builder configuration.
#[derive(Debug, Default, Clone)]
#[non_exhaustive]
pub struct RoutePolicies {
    /// Auth router, WebSocket gateway, and HTTPS enforcement before dispatch.
    #[cfg(feature = "auth")]
    pub(crate) auth: Option<std::sync::Arc<orion_auth::AuthRouter>>, #[cfg(feature = "wss")] pub(crate) wss: Option<std::sync::Arc<crate::wss_gateway::WssGateway>>, pub(crate) https_policy: HttpsPolicy,
    /// Trusted proxy CIDRs allowed to set `X-Forwarded-For` (empty = none trusted).
    pub(crate) trusted_proxies: Vec<String>,
    /// Pre-parsed form of `trusted_proxies` (empty when parsing failed or unset).
    pub(crate) trusted_cidrs: TrustedCidrs,
    /// Forwarded-for header name honored from trusted proxies (default
    /// `x-forwarded-for`).
    pub(crate) proxy_header: Option<String>,
    /// Opt-in trust shorthands (loopback/private/link-local) merged into
    /// the trusted proxy set.
    pub(crate) proxy_trust: crate::proxy_trust::ProxyTrustConfig,
    /// Realm for `WWW-Authenticate` challenges on 401 responses.
    pub(crate) basic_realm: Option<String>, pub(crate) auth_challenge_extras: ChallengeExtrasOwned, pub(crate) early_hints: Vec<String>,
    /// Scheme selection for 401 challenges at finish sites (see enum).
    pub(crate) auth_challenge_mode: AuthChallengeMode,
    /// Request-id derivation mode applied at ingress (see enum).
    pub(crate) request_id_mode: RequestIdMode, pub(crate) request_id_header: Option<String>, #[cfg(feature = "resilience")] pub(crate) request_id_generator: Option<crate::request_hooks::RequestIdGenerator>, pub(crate) response_time_header_mode: orion_contracts::ResponseTimeHeaderMode,
    /// Minimum response size worth gzipping (default 512 when unset).
    pub(crate) gzip_threshold_bytes: Option<usize>, pub(crate) response_encoders: CodingEncoders, pub(crate) request_decoders: crate::http_gunzip::RequestDecoders, // Access-log runtime and span exporter emitted after dispatched responses.
    #[cfg(feature = "resilience")]
    pub(crate) access_log: Option<crate::access_log::AccessLogRuntime>, #[cfg(feature = "resilience")] pub(crate) span_exporter: Option<crate::server_span::SpanRuntime>,
    /// Opt-in metrics surfaces, effective RED gate, and response compression flag.
    pub(crate) metrics_opt_ins: MetricsOptIns, pub(crate) telemetry_gate: TelemetryGate, pub(crate) response_compression: bool,
    /// Optional runtime switch pausing TCP acceptance across clones.
    pub(crate) accept_control: Option<std::sync::Arc<crate::tcp_accept::AcceptControl>>,
    /// Per-socket options applied to every accepted TCP connection (opt-in).
    pub(crate) tcp_accept_options: crate::tcp_accept::TcpAcceptOptions,
    /// Compression effort, health indicators, live proxy override, timeouts and wire limits.
    pub(crate) compression_level: orion_codec::CompressionLevel, #[cfg(feature = "resilience")] pub(crate) health_probes: RegisteredHealthProbes, pub(crate) health_probe_timeout_ms: u64, pub(crate) live_trusted_proxies: Option<crate::proxy_trust::LiveTrustedProxies>, pub(crate) timeouts: crate::server_config::ServerTimeouts, pub(crate) http_limits: crate::server_config::HttpLimits,
    /// Writer defaults (`Server` header, suppressed defaults).
    pub(crate) writer: WriterPolicy,
    /// Reject every non-GET/HEAD method at dispatch (opt-in anti-DoS); max parsed `Range` elements (`0` = default); Unix socket file mode (`None` keeps `0o600`).
    pub(crate) get_only: bool, pub(crate) max_ranges: usize, pub(crate) default_layout: Option<String>,
    /// Per-request isolation profile, header casing policy, and connection lifetime cap.
    pub(crate) dispatch_profile: crate::server_config::DispatchProfile, pub(crate) header_case: crate::server_config::HeaderCasePolicy, pub(crate) connection_lifetime: crate::server_config::ConnectionLifetime, pub(crate) call_metadata_mode: crate::metadata_mode::CallMetadataMode, pub(crate) closing_behavior: crate::server_config::ClosingBehavior, #[cfg(feature = "resilience")] pub(crate) after_response: Option<crate::after_response::AfterResponseRunner>, #[cfg(feature = "resilience")] pub(crate) method_override: crate::pipeline::method_override::MethodOverrideMode, pub(crate) timing_allow_origin: crate::server_timing::TimingAllowOriginPolicy,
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
    pub(crate) redirects: RedirectTable, #[cfg(feature = "rest")] pub(crate) rewrites: orion_transport_rest::rewrite::RewriteTable, pub(crate) security_headers: Option<orion_security::SecurityHeadersPolicy>, #[cfg(feature = "rest")] pub(crate) ip_filter: Option<crate::ip_filter::SharedIpFilterPolicy>, pub(crate) app_state: Option<std::sync::Arc<crate::state::AppState>>, pub(crate) namespaced_state: Option<crate::state::NamespacedStateStore>, pub(crate) json_codec: Option<crate::state::JsonCodecHandle>, pub(crate) security_headers_plain: std::sync::Arc<[(String, String)]>, pub(crate) security_headers_tls: std::sync::Arc<[(String, String)]>,
    /// Optional streaming invoker, probe state, and load-shedding gate.
    pub(crate) streaming_invoker: Option<StreamingInvokerSlot>, pub(crate) kube_probes: Option<std::sync::Arc<crate::probe_state::KubeProbeState>>, pub(crate) load_shedder: Option<std::sync::Arc<crate::load_shedder::PressureShedderGate>>,
    /// Path prefixes exempt from the transport request timeout (long-lived
    /// streaming or upgrade routes declared by the consumer).
    pub(crate) timeout_exempt_paths: Vec<String>,
    /// Bind listeners with `SO_REUSEPORT` so several processes can share one port (opt-in).
    #[cfg_attr(not(all(feature = "resilience", feature = "rest")), expect(dead_code, reason = "only rest/tls listeners read reuse_port"))]
    pub(crate) reuse_port: bool,
    /// Optional custom handler for requests matching no route.
    #[cfg(feature = "rest")]
    pub(crate) not_found_handler: Option<HandlerSlot<NotFoundHandlerFn>>,
    /// Optional custom handler for requests matching a path with a disallowed method.
    #[cfg(feature = "rest")]
    pub(crate) method_not_allowed_handler: Option<HandlerSlot<MethodNotAllowedHandlerFn>>,
}
impl RoutePolicies {
    /// Creates policies with no auth, WebSocket gateway, or redirects.
    #[must_use]
    pub fn new() -> Self { Self::default() }
    /// Records one HTTP outcome when this application has telemetry enabled.
    #[cfg(feature = "resilience")]
    pub(crate) fn record_http_outcome(&self, status: u16, started: std::time::Instant) {
        if self.telemetry_gate.is_on() { crate::access_log::record_http_outcome(status, started); }
    }

    /// Selects request-id derivation at ingress (see `RequestIdMode`).
    #[must_use] pub fn with_request_id_mode(mut self, mode: RequestIdMode) -> Self { self.request_id_mode = mode; self }
    /// Overrides the inbound/outbound request-id header name (default `"x-request-id"`).
    #[must_use] pub fn with_request_id_header(mut self, header: impl Into<String>) -> Self { self.request_id_header = Some(header.into().to_ascii_lowercase()); self }
    /// Installs an opt-in custom request-id generator factory (strictly ASCII-validated at ingress).
    #[cfg(feature = "resilience")] #[must_use] pub fn with_request_id_generator(mut self, generator: crate::request_hooks::RequestIdGenerator) -> Self { self.request_id_generator = Some(generator); self }
    /// Installs an opt-in bounded post-flush `after_response` hook runner.
    #[cfg(feature = "resilience")] #[must_use] pub fn with_after_response(mut self, runner: crate::after_response::AfterResponseRunner) -> Self { self.after_response = Some(runner); self }
    /// Selects opt-in HTTP method override mode (`Disabled` by default).
    #[cfg(feature = "resilience")] #[must_use] pub const fn with_method_override(mut self, mode: crate::pipeline::method_override::MethodOverrideMode) -> Self { self.method_override = mode; self }
    /// Selects opt-in `Timing-Allow-Origin` response header policy (`Off` by default).
    #[must_use] pub fn with_timing_allow_origin(mut self, policy: crate::server_timing::TimingAllowOriginPolicy) -> Self { self.timing_allow_origin = policy; self }

    /// Selects which scheme finish sites challenge with on 401 responses.
    #[must_use] pub fn with_auth_challenge_mode(mut self, mode: AuthChallengeMode) -> Self { self.auth_challenge_mode = mode; self }
    /// Selects the response-time header emitted at finish sites (see enum).
    #[must_use] pub fn with_response_time_header_mode(mut self, mode: orion_contracts::ResponseTimeHeaderMode) -> Self { self.response_time_header_mode = mode; self }

    /// Sets the declarative redirect table applied before REST dispatch.
    #[cfg(feature = "rest")]
    #[must_use]
    pub fn with_redirects(mut self, redirects: RedirectTable) -> Self { self.redirects = redirects; self }
    /// Sets the rewrite table applied once before redirect and routing.
    #[cfg(feature = "rest")]
    #[must_use]
    pub fn with_rewrites(mut self, rewrites: orion_transport_rest::rewrite::RewriteTable) -> Self { self.rewrites = rewrites; self }
    /// Sets the security-headers policy injected at finish sites (pre-rendered per transport).
    #[must_use] pub fn with_security_headers(mut self, policy: orion_security::SecurityHeadersPolicy) -> Self { self.security_headers_plain = std::sync::Arc::from(policy.render_headers_for_transport(orion_security::TransportPosture::Plain)); self.security_headers_tls = std::sync::Arc::from(policy.render_headers_for_transport(orion_security::TransportPosture::Tls)); self.security_headers = Some(policy); self } pub(crate) fn security_headers_for(&self, posture: orion_security::TransportPosture) -> &[(String, String)] { match posture { orion_security::TransportPosture::Tls => &self.security_headers_tls, _ => &self.security_headers_plain } }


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
    /// Per-route concurrency bulkhead shared across policy clones.
    pub bulkhead: Option<std::sync::Arc<orion_resilience::Bulkhead>>,
    /// Render the route CSP with a per-request script nonce when pipeline entropy is configured.
    pub csp_nonce: bool,
    /// Accepted credential kinds (`bearer`, `api_key`, `cookie`, `internal`); empty = any.
    pub auth_modes: Vec<String>,
    /// Deprecation signal emitted on responses for this route, when set.
    #[cfg(feature = "rest")]
    pub deprecation: Option<orion_transport_rest::versioning::DeprecationNotice>,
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
    /// Per-route `Link` values queued as early hints for this route.
    pub early_hints: Vec<String>,
    /// Optional route/group error recoverer consulted before global recoverers.
    #[cfg(feature = "resilience")]
    pub error_recoverer: Option<crate::route_recovery::RouteRecoverer>,
    /// Optional API version required for this route/group.
    #[cfg(feature = "rest")]
    pub required_version: Option<orion_transport_rest::ApiVersion>,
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
    /// Caps concurrent handler executions for this route (`0` clamps to `1`).
    #[must_use]
    pub fn with_bulkhead_limit(mut self, max_concurrent: usize) -> Self {
        self.bulkhead = Some(std::sync::Arc::new(orion_resilience::Bulkhead::new(max_concurrent.max(1))));
        self
    }
    /// Sets CSRF enforcement for the route.
    #[must_use]
    pub fn with_csrf(mut self, csrf: CsrfEnforcement) -> Self { self.csrf = csrf; self }
    /// Sets the prebuilt `Content-Security-Policy` header value.
    #[must_use]
    pub fn with_csp(mut self, csp: &str) -> Self { self.csp = Some(String::from(csp)); self }

    /// Restricts the route to the given credential kinds.
    #[must_use]
    pub fn with_auth_modes(mut self, modes: &[&str]) -> Self { self.auth_modes = modes.iter().map(|mode| String::from(*mode)).collect(); self }

    /// Attaches a deprecation signal emitted on this route's responses.
    #[cfg(feature = "rest")]
    #[must_use]
    pub fn with_deprecation(
        mut self,
        notice: orion_transport_rest::versioning::DeprecationNotice,
    ) -> Self {
        self.deprecation = Some(notice);
        self
    }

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
#[path = "route_policies_tests.rs"]
mod tests;
