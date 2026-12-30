#![doc = include_str!("../README.md")]

#[cfg(feature = "pq")]
#[path = "pq_sdk.rs"]
pub mod pq;
pub mod admission;
#[cfg(feature = "auth")]
pub mod auth_audit;
#[cfg(feature = "resilience")]
pub mod app_signal;
#[cfg(feature = "resilience")]
pub mod builder;
#[cfg(feature = "resilience")]
mod builder_transports;
#[cfg(feature = "resilience")]
mod builder_timeouts;
#[cfg(all(feature = "resilience", feature = "rest"))]
mod builder_fallback;
pub mod header_sanitize;
mod connection_lifetime;
pub mod metadata_mode;
pub use metadata_mode::CallMetadataMode;
#[cfg(feature = "toml-config")]
pub mod config_reload;
#[cfg(feature = "toml-config")]
pub mod config_resolve;
pub mod app_reload;
#[cfg(feature = "rest-formats")]
pub mod formats;
#[cfg(feature = "rest-formats")]
mod version_negotiation;
#[cfg(feature = "data")]
pub mod data {
    //! Opt-in data-layer contracts, unit-of-work, ledger, and outbox re-exports.
    pub use orion_data::{
        CrudOperation, CrudPolicy, CursorRequest, DataValue, DriverKind, DriverPort, DriverRow,
        FilterExpr, FilterOp, InMemoryDriver, InMemoryLedger, InMemoryOutbox,
        InMemoryUnitOfWork, OutboxContract, OutboxRecord, OutboxStatus, Projection, QuerySpec,
        SortDirection, SortSpec, StandardErrorTranslator, TableContract, sign_cursor,
        verify_cursor,
    };
}
#[cfg(all(feature = "http3", feature = "resilience"))]
pub(crate) mod h3_server;
#[cfg(feature = "resilience")]
pub(crate) mod http_chunked;
#[cfg(feature = "resilience")]
pub(crate) mod http_conn;
#[cfg(feature = "resilience")]
pub(crate) mod http_drain;
#[cfg(feature = "resilience")]
pub(crate) mod http_dispatch;
#[cfg(feature = "resilience")]
pub(crate) mod http_abort;
#[cfg(feature = "resilience")]
pub(crate) mod http_stream;
#[cfg(feature = "resilience")]
pub(crate) mod http_stream_trailers;
#[cfg(feature = "rest")]
pub mod rest_router_head;
#[cfg(feature = "rest")]
pub use rest_router_head::ExposeHeadRoutes;
pub use server_config::ClosingBehavior;
pub mod h2_settings;
#[cfg(feature = "resilience")]
pub(crate) mod http_targets;
#[cfg(all(feature = "resilience", feature = "rest"))]
pub(crate) mod http_redirect;
pub mod http_probe;
pub(crate) mod http_gunzip;
pub mod http_proxy;
pub mod ip_filter;
#[cfg(feature = "resilience")]
pub mod admin_auth;
pub mod profiling;
pub mod stats_reporter;
#[cfg(feature = "resilience")]
pub(crate) mod http_io;
pub mod cooperative;
pub mod runtime_metrics;
pub mod respond;
pub mod runtime_tuning;
#[cfg(feature = "resilience")]
pub mod http_envelopes;
mod tcp_accept;
#[cfg(feature = "resilience")]
pub mod http_server;
#[cfg(all(feature = "resilience", feature = "rest", feature = "tls"))]
pub mod https_server;
#[cfg(all(feature = "mcp", feature = "resilience"))]
mod mcp_wiring;
#[cfg(feature = "resilience")]
mod http_adapters;
#[cfg(feature = "rest")]
pub mod binder;
pub mod state;
#[cfg(feature = "resilience")]
pub mod after_response;
#[cfg(feature = "resilience")]
pub use after_response::{AfterResponseEvent, AfterResponseHookFn, AfterResponseRunner};
pub mod cookie_jar;
pub use cookie_jar::CookieJar;
#[cfg(feature = "resilience")] pub mod interceptor_combinators;
#[cfg(feature = "resilience")] pub use interceptor_combinators::{ExceptInterceptor, InterceptScope};
pub mod language_detect;
pub use language_detect::{DetectedLanguage, LanguagePolicy, LanguageSource, VaryPolicy};
pub mod server_timing;
pub use server_timing::{MAX_SERVER_TIMING_ENTRIES, ServerTimingMetric, ServerTimingRecorder, TimingAllowOriginPolicy};
#[cfg(feature = "wss")]
pub mod wss_cork;
#[cfg(feature = "wss")]
pub use wss_cork::{DEFAULT_CORK_MAX_BYTES, DEFAULT_CORK_MAX_FRAMES, WssCork, validate_wss_json_frame};
#[cfg(feature = "resilience")]
pub mod scoped_group;
#[cfg(feature = "resilience")]
pub use scoped_group::{HookScope, ScopeDedupKey, ScopedGroup, ScopedGroupInvoker, ScopedHookFn, ScopedNotFoundFn, ScopedRouteFn};
#[cfg(feature = "rest")]
pub use rest_router::MountOptions;
#[cfg(feature = "wss")]
pub mod wss_async_handler;
#[cfg(feature = "wss")]
pub use wss_async_handler::{WssAsyncHandlerConfig, WssAsyncMessageHandler, WssOverflowCloseCode};
#[cfg(feature = "resilience")]
pub use durable_scope::{DurableScopeAttachment, DurableScopeStrategy, active_durable_scope};
#[cfg(feature = "rest-formats")]
pub use sse_hub::SlowSubscriberPolicy;
#[cfg(feature = "rest")]
pub mod templates;
pub mod probe_state;
pub mod load_shedder;
#[cfg(feature = "uds")]
pub mod uds;
#[cfg(feature = "resilience")]
pub mod request_hooks;
#[cfg(all(feature = "uds", unix))]
pub mod uds_server;
#[cfg(all(feature = "rest", feature = "tls"))]
pub mod tls_wiring;
#[cfg(feature = "resilience")]
pub mod transport_profile;
#[cfg(feature = "resilience")]
pub mod transport_quotas;
#[cfg(feature = "resilience")]
pub mod pipeline;
#[cfg(feature = "resilience")] pub mod scoped_providers;
#[cfg(feature = "resilience")] mod durable_scope;
#[cfg(feature = "resilience")] pub use scoped_providers::{
    DurableScopeId, MAX_DURABLE_SCOPES, RequestScopeGuard, ScopedProviderRegistry,
};
#[cfg(feature = "resilience")]
pub mod pipeline_edge;
#[cfg(all(test, feature = "resilience"))]
mod pipeline_edge_tests;
#[cfg(all(test, feature = "resilience"))]
mod http_server_tests;
#[cfg(feature = "resilience")]
pub mod pipeline_hooks;
#[cfg(feature = "resilience")]
pub mod interceptor;
#[cfg(feature = "resilience")]
pub mod route_recovery;
pub mod job_routes;
#[cfg(feature = "resilience")]
pub mod body_encryption;
#[cfg(feature = "resilience")]
pub mod response_cache;
#[cfg(feature = "openapi")]
pub mod openapi_adapter;
#[cfg(feature = "openapi")]
pub mod openapi_derive;
#[cfg(feature = "resilience")]
pub mod pipeline_request;
#[cfg(all(feature = "resilience", feature = "auth"))]
pub mod pipeline_auth;
#[cfg(feature = "auth")]
pub mod remote_auth;
#[cfg(feature = "auth")]
pub mod remote_grant;
#[cfg(all(feature = "auth", feature = "rest", feature = "tls"))]
pub mod asymmetric_auth;
#[cfg(feature = "auth")]
pub mod identity_routes;
#[cfg(feature = "auth")]
pub mod identity_store;
pub mod deterministic;
pub mod reload;
pub mod server_config;
#[cfg(feature = "resilience")]
pub mod shared;
pub mod webhook_ingress;
#[cfg(feature = "resilience")]
pub mod webhook_dispatch;
#[cfg(feature = "wss")]
pub mod wss_gateway;
#[cfg(feature = "wss")]
mod wss_session;
#[cfg(feature = "rest-formats")]
pub mod sse_hub;
#[cfg(feature = "rest-formats")]
mod sse_stream;
#[cfg(all(test, feature = "wss"))]
mod wss_upgrade_tests;
#[cfg(feature = "resilience")]
pub(crate) mod app;
#[cfg(feature = "resilience")]
pub(crate) mod access_log;
#[cfg(feature = "resilience")]
pub mod server_span;
#[cfg(feature = "resilience")]
pub mod trace_scope;
#[cfg(feature = "resilience")]
pub mod observability;
#[cfg(feature = "resilience")]
pub mod app_logger;
#[cfg(feature = "resilience")]
pub mod file_log_sink;
#[cfg(feature = "resilience")] pub mod health_probes;
#[cfg(feature = "serverless")]
pub mod serverless;
#[cfg(feature = "serverless")]
pub mod serverless_runtime;
#[cfg(all(test, feature = "resilience"))]
mod access_log_finish_tests;
#[cfg(all(test, feature = "resilience"))]
mod access_log_tests;
#[cfg(all(test, feature = "resilience"))]
mod observability_tests;
#[cfg(all(test, feature = "resilience"))]
mod server_span_tests;
mod http_metrics;
pub(crate) mod proxy_trust;
pub mod route_policies;
#[cfg(feature = "rest-formats")]
pub mod formats_policy;
pub mod extractors;
#[cfg(feature = "rest")]
pub mod rest_router;
pub mod idempotency;
#[cfg(any(feature = "resilience", feature = "rest"))]
mod http_date;
#[cfg(feature = "rest")]
pub mod static_files;

pub use h2_settings::H2Settings;
#[cfg(feature = "resilience")]
pub use admin_auth::AdminAuthorizer;
pub use profiling::{ProfileCapturePort, ProfileFormat};
pub use stats_reporter::{StatsReporter, StatsSnapshot};
pub use http_proxy::{HttpProxyAdapter, ProxyExchange, ProxyRequestModifier, ProxyResponseModifier};
#[cfg(feature = "resilience")]
pub use http_envelopes::{cursor_page_response, page_response};
pub use runtime_metrics::{RuntimeMetricsSnapshot, runtime_metrics};
pub use runtime_tuning::{RuntimeTuning, TunedRuntime};
pub use tcp_accept::{AcceptControl, TcpAcceptOptions, TcpNodelay};
#[cfg(feature = "rest")]
pub use templates::{DirTemplateEngine, MissingKeyPolicy};
pub use state::{AppState, DispatchExtensions, JsonCodecHandle, NamespacedStateStore};
pub use probe_state::KubeProbeState;
pub use load_shedder::{PressureShedderGate, CpuSampler, LoadShedPermit, system_cpu_sampler};
#[cfg(feature = "resilience")]
pub use server_span::{SpanRuntime, export_user_span, user_span, with_user_span, with_user_span_async};
#[cfg(feature = "resilience")]
pub use trace_scope::{
    current_ambient_log_fields, current_ambient_request_id, current_ambient_trace,
    with_ambient_log_fields, with_ambient_trace,
};
#[cfg(feature = "resilience")]
pub use access_log::{
    AccessLogCompletionHook, AccessLogExcluder, AccessLogExtraFieldProvider, AccessLogFormat, LogCapture,
};
#[cfg(feature = "resilience")]
pub use app_logger::{
    AppLogger, LogOutputFormat, global_logger, log_debug, log_error, log_fatal, log_info,
    log_panic, log_trace, log_warn, set_global_logger,
};
#[cfg(feature = "serverless")]
pub use serverless::TestOptions;
pub use route_policies::HttpsPolicy;
pub use admission::{ConnectionAdmission, ConnectionGuard, ProviderVitals, RequestGuard};
#[cfg(feature = "resilience")]
pub use app::App;
pub use orion_contracts::{
    BoundedChunkSink, ResponseChunkSink, StreamedOperationHead, StreamingOperationInvoker,
};
#[cfg(feature = "resilience")]
pub use builder::AppBuilder;
pub use server_config::{BindAddress, StartMode};
#[cfg(feature = "auth")]
pub use auth_audit::record_auth_failure;
pub use header_sanitize::sanitize_inbound_headers;
pub use webhook_ingress::{VerifiedWebhook, verify_ingress, verify_webhook_http};
#[cfg(feature = "resilience")]
pub use webhook_dispatch::{Backoff, DispatchOutcome, RetryClass, WebhookDispatcher, classify_status};
#[cfg(feature = "wss")]
pub use wss_gateway::{WssGateway, WssUpgrade};
#[cfg(feature = "wss")]
pub use wss_session::WssMessageHandler;
#[cfg(feature = "rest-formats")]
pub use sse_hub::{HeartbeatPolicy, SseHub, SseHubConfig};
pub use ip_filter::{ClientIpSource, IpFilterPolicy, SharedIpFilterPolicy, UnixSocketAdmission};
pub use orion_security::CsrfCookieMode;
#[cfg(feature = "rest-formats")]
pub use formats_policy::{BuiltinFormats, FormatsPolicy};
#[cfg(feature = "rest-formats")]
pub use formats::dispatch_formats;
#[cfg(feature = "toml-config")]
pub use config_reload::{
    FlagGateGuard, FileConfigSource, OperationalConfig, apply_config_candidate,
    parse_operational_config, run_config_reload_loop,
};
#[cfg(feature = "toml-config")]
pub use config_resolve::{
    parse_operational_config_json_with, parse_operational_config_json_with_documents, parse_operational_config_json_with_documents_and_prefixes, parse_operational_config_json_with_prefixes,
    parse_operational_config_with, parse_operational_config_with_documents, parse_operational_config_with_documents_and_prefixes, parse_operational_config_with_prefixes,
};
#[cfg(feature = "resilience")]
pub use http_probe::readiness_report;
pub use http_version::HttpTransportVersion;
#[cfg(feature = "resilience")]
pub use http_server::{
    append_set_cookie, read_request, serve_admin, serve_admin_with_stats_reporter, write_response,
};
#[cfg(all(feature = "resilience", feature = "rest", feature = "tls"))]
pub use https_server::serve_https;
#[cfg(feature = "resilience")]
pub use request_hooks::{ErrorRecoveryChain, GuardOutcome, dispatch_with_hooks};
pub use proxy_trust::{TrustScope, UnixForwarding};
pub use route_policies::{CodingEncoderFn, RoutePolicies};
#[cfg(feature = "resilience")]
pub use route_policies::{
    AuthChallengeMode, CsrfEnforcement, RequestIdMode, RouteInventoryEntry, RoutePolicy, RouteTable,
};
#[cfg(feature = "resilience")]
pub use transport_profile::{
    H3_MAX_PAYLOAD_BYTES, SSE_MAX_PAYLOAD_BYTES, UDP_MAX_PAYLOAD_BYTES, TransportFamily,
    TransportProfile, has_parity_stages,
};
#[cfg(feature = "resilience")]
pub use transport_quotas::UniformQuota;
#[cfg(feature = "uds")]
pub use uds::{UnixBindingSupport, binding_support};
#[cfg(all(feature = "rest", feature = "tls"))]
pub use tls_wiring::{PemReloadSource, TlsReloadBridge, run_tls_reload_loop};
#[cfg(all(feature = "rest", feature = "tls"))]
pub use orion_transport_rest::{ReloadableTlsAcceptor, ServerTlsConfig, TlsMinVersion};
#[cfg(all(feature = "resilience", feature = "auth"))]
pub use pipeline_auth::{RoleRouteGuard, RouterAuthHook};
#[cfg(feature = "auth")]
pub use remote_auth::{RemoteJwksProvider, RemoteOAuthIntrospector};
#[cfg(feature = "auth")]
pub use remote_grant::RemoteGrantExchanger;
#[cfg(all(feature = "auth", feature = "rest", feature = "tls"))]
pub use asymmetric_auth::{CryptoJwksVerifier, SharedAsymmetricVerifier};
#[cfg(feature = "auth")]
pub use identity_routes::{
    IdentityAdapter, IdentityConfig, IdentityService, RegistrationClaimsPolicy,
};
#[cfg(feature = "auth")]
pub use identity_store::{
    IdentityStore, IdentityUser, InMemoryIdentityStore, KeyedPasswordHasher,
    PasswordHashGenerator,
};
#[cfg(feature = "resilience")]
pub use pipeline::{
    AuthHook, AuthIdentity, CallLayer, CredentialTransport, ErrorRendererFn, RouteGuard, PanicReporting, PanicReportingMode, Pipeline,
    QuotaRefundPolicy, RateLimitHeaderMode,
};
#[cfg(feature = "resilience")]
pub use interceptor::{BodyChecker, InvocationInterceptor, ErrorRecoverer, InterceptDecision, intercept_around_fn, intercept_both_fn, intercept_fn};
pub use job_routes::JobRoutes;
#[cfg(feature = "resilience")]
pub use body_encryption::{BodyEncryption, SealingErrorRecoverer};
#[cfg(feature = "resilience")]
pub use response_cache::ResponseCache;
#[cfg(feature = "openapi")]
pub use openapi_adapter::{
    NEUTRAL_UI_HTML, OPENAPI_JSON_PATH, OPENAPI_UI_PATH, OpenApiAdapter, OpenApiDerivedConfig,
    OpenApiUi, ReferenceUiConfig,
};
#[cfg(feature = "resilience")]
pub use pipeline_hooks::StageHook;
#[cfg(feature = "resilience")]
pub use pipeline_request::PipelineRequest;
pub use reload::{
    fn_source, invalid_reload, run_reload_loop, FnReloadSource, ReloadOutcome, ReloadSignal,
    ReloadSource, Reloadable, SignalReceiver,
};
pub use server_config::{ConnectionLifetime, DispatchProfile, HeaderCasePolicy, HttpLimits, HttpVersionPolicy, HostSettings, ServerListener, ServerTimeouts, TlsPaths};
pub use orion_codec::CompressionLevel;
pub use orion_contracts::{AuthPrincipal, error_codes};
pub use orion_runtime::{HookEvent, ManagedComponent, ComponentRegistry};
pub use deterministic::order_jobs_for_tick;
pub use extractors::{
    BearerToken, CallExtractor, JsonPayload, PageParams, PrincipalExtractor, TenantExtractor, extract,
};
#[cfg(feature = "rest")]
pub use extractors::{SourceExtractor, resolve_source_chain};
#[cfg(feature = "rest")]
pub use rest_router::{PageView, RestGroup, RestRequest, RestRouterInvoker};
#[cfg(feature = "rest")]
pub use orion_transport_rest::router::{ConstraintPredicate, ConstraintRegistry};
pub use idempotency::{IdempotencyConfig, IdempotencyInvoker};
#[cfg(feature = "rest")]
pub use static_files::{
    HiddenPathPolicy, StaticFallbackPolicy, StaticFilesConfig, StaticFilesInvoker,
};
#[cfg(feature = "auth")]
pub use orion_auth::{
    CookieScriptAccess, CookieTransport, SameSitePolicy, SessionCookieBuilder, SessionId,
};
pub use orion_mux::peer_auth;
pub use orion_mux::http_version;
pub use orion_mux::http_request;
pub use orion_mux::http_util;
#[cfg(feature = "resilience")]
pub mod pipeline_operation;
#[cfg(feature = "resilience")]
pub use pipeline_operation::invoke_operation_pipeline;
#[cfg(all(unix, feature = "uds"))]
pub use peer_auth::extract_unix_peer_credentials;
pub use orion_mux::http_request::HttpRequest;
pub use orion_mux::{DatagramProtocolAdapter, DetectedProtocol, HttpAdapterResponse, HttpProtocolAdapter, IncrementalSniffer, MatchPriority, PrefixedIo, ProbeScope, ProbeState, ProtocolMux, StreamProtocolAdapter, StreamResponse, SniffDecision, adapter_boot_order, adapter_shutdown_order, sniff_preface};
pub use orion_mux::mux_guard::{GoAwayFrame, RapidResetGuard};
#[cfg(feature = "udp")]
pub use orion_mux::mux_udp::{UdpEchoAdapter, UdpGuardedAdapter};
pub use orion_mux::net_consts::{NET_TCP, NET_TCP4, NET_TCP6, NET_UDP, NET_UDP4, NET_UDP6, NET_UNIX};
pub use orion_runtime::audit_bridge::AuditBridge;
#[cfg(feature = "rpc-batch")]
pub mod rpc_batch;
#[cfg(feature = "rpc-batch")]
pub use rpc_batch::{RpcBatchConfig, RpcBatchDispatcher, RpcBatchItemOutcome, batch_http_status};
#[cfg(feature = "wss")]
pub mod wss_hooks;
#[cfg(feature = "wss")]
pub use wss_hooks::{
    WsErrorHandler, WssConnectHandler, WssDisconnectHandler, WssDisconnectReason, WssSessionError,
};
#[cfg(feature = "resilience")] pub mod app_standalone;
#[cfg(feature = "resilience")] pub use app_standalone::StandaloneApp;
pub mod executor_lag;
pub use executor_lag::{ExecutorLagIndicator, ExecutorLagMonitor};
#[cfg(feature = "outbound-http")]
pub mod http_health_indicator;
#[cfg(feature = "outbound-http")]
pub use http_health_indicator::{HealthProbeMethod, HttpHealthIndicator};
#[cfg(feature = "resilience")] pub mod request_id;
#[cfg(feature = "resilience")] pub use request_id::{RequestIdGenerator, normalize_request_id_with_policy};
#[cfg(feature = "serverless")]
pub mod serverless_context;
#[cfg(feature = "serverless")]
pub(crate) mod serverless_lambda_codec;
#[cfg(feature = "serverless")]
pub mod serverless_stream;
#[cfg(feature = "serverless")]
pub use serverless_context::{ExecutionContext, InvocationBindings};
#[cfg(feature = "serverless")]
pub use serverless_stream::ServerlessStreamResponse;
