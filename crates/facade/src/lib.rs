//! Ergonomic facade, `ProtocolMux`, SSRF-guarded outbound clients, UDS peer credentials, and isolated `TestHarness`.

/// Opt-in post-quantum SDK surface, present only with the `pq` feature.
///
/// Consumers needing the full parameter set can depend on `orion_pq`
/// directly; this module is the curated zero-cost entry point.
#[cfg(feature = "pq")]
pub mod pq {
    pub use orion_pq::kem::{MlKem1024, MlKem512};
    pub use orion_pq::ml_kem::MlKem768;
    pub use orion_pq::slh_dsa::{
        SlhDsaSha2_128f, SlhDsaSha2_128s, SlhDsaShake128f, SlhDsaShake128s,
    };
    pub use orion_pq::xwing::MlKem768XWing;
    pub use orion_pq::{
        MlDsa44, MlDsa65, MlDsa87, PqError, X25519PublicKey, X25519SecretKey, wipe_bytes,
    };
}

pub mod admission;
#[cfg(feature = "auth")]
pub mod auth_audit;
#[cfg(feature = "resilience")]
pub mod app_signal;
pub mod audit_bridge;
pub mod bidi_session;
#[cfg(feature = "resilience")]
pub mod builder;
pub mod client;
pub mod dns_guard;
pub mod header_sanitize;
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
#[cfg(feature = "http3")]
pub mod h3_adapter;
#[cfg(feature = "wire-gateway")]
pub mod gateway;
pub mod harness;
mod harness_redirect;
#[cfg(feature = "resilience")]
pub(crate) mod http_drain;
#[cfg(feature = "resilience")]
pub(crate) mod http_dispatch;
#[cfg(feature = "resilience")]
pub(crate) mod http_targets;
#[cfg(all(feature = "resilience", feature = "rest"))]
pub(crate) mod http_redirect;
#[cfg(feature = "resilience")]
pub mod http_probe;
#[cfg(feature = "resilience")]
pub mod http_server;
#[cfg(all(feature = "resilience", feature = "rest", feature = "tls"))]
pub mod https_server;
pub mod mcp;
#[cfg(feature = "mcp")]
pub mod mcp_adapter;
#[cfg(all(feature = "mcp", feature = "resilience"))]
mod mcp_wiring;
#[cfg(feature = "resilience")]
mod http_adapters;
pub mod mux;
pub mod mux_dispatch;
pub mod mux_guard;
#[cfg(feature = "udp")]
pub mod mux_udp;
pub mod peer_auth;
#[cfg(feature = "uds")]
pub mod uds;
pub(crate) mod http_util;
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
#[cfg(feature = "resilience")]
pub mod pipeline_edge;
#[cfg(all(test, feature = "resilience"))]
mod pipeline_edge_tests;
#[cfg(all(test, feature = "resilience"))]
mod http_server_tests;
#[cfg(feature = "resilience")]
pub mod pipeline_hooks;
#[cfg(feature = "resilience")]
pub mod pipeline_request;
#[cfg(all(feature = "resilience", feature = "auth"))]
pub mod pipeline_auth;
pub mod outbound;
pub mod deterministic;
pub mod reload;
pub mod server_config;
#[cfg(feature = "resilience")]
pub mod shared;
pub mod test_client;
pub mod udp;
pub mod webhook_ingress;
#[cfg(any(feature = "wss", feature = "grpc"))]
pub mod wire_session;
#[cfg(feature = "wss")]
pub mod wss_gateway;
#[cfg(all(test, feature = "wss"))]
mod wss_upgrade_tests;
#[cfg(feature = "resilience")]
mod http_metrics;
pub mod route_policies;
pub use route_policies::HttpsPolicy;

pub use admission::{
    ConnectionAdmission, ConnectionGuard, ProviderVitals, RequestGuard,
};
pub use bidi_session::{BidiCarrier, BidiSession};
#[cfg(feature = "resilience")]
pub use builder::{App, AppBuilder};
pub use server_config::{BindAddress, StartMode};
pub use audit_bridge::AuditBridge;
#[cfg(feature = "auth")]
pub use auth_audit::record_auth_failure;
pub use dns_guard::validate_resolved;
pub use header_sanitize::sanitize_inbound_headers;
pub use webhook_ingress::{VerifiedWebhook, verify_ingress, verify_webhook_http};
pub use peer_auth::UdsPeerPolicy;
#[cfg(feature = "wss")]
pub use wss_gateway::{WssGateway, WssUpgrade};
#[cfg(all(unix, feature = "uds"))]
pub use client::extract_unix_peer_credentials;
#[cfg(feature = "outbound-sse")]
pub use outbound::SseClient;
pub use client::{ClientTarget, ClientTlsConfig, OutboundHttpClient};
pub use outbound::PinConfig;
#[cfg(feature = "rest-formats")]
pub use formats::dispatch_formats;
#[cfg(feature = "toml-config")]
pub use config_reload::{
    FlagGateGuard, FileConfigSource, OperationalConfig, apply_config_candidate,
    parse_operational_config, run_config_reload_loop,
};
#[cfg(feature = "toml-config")]
pub use config_resolve::parse_operational_config_with;
#[cfg(feature = "http3")]
pub use h3_adapter::H3ProtocolAdapter;
#[cfg(feature = "wire-gateway")]
pub use gateway::{GatewayOperation, GrpcStatus, WireGateway, gateway_rest_to_tlv, gateway_tlv_to_rest, translate_json_to_tlv, translate_tlv_to_json};
#[cfg(feature = "resilience")]
pub use http_probe::readiness_report;
pub use harness::{
    EventRecorder, HarnessRedirectPolicy, HarnessResponse, PolicyMatrix, TestHarness, TestMesh,
    TokenForger,
};
mod http_version;
pub use http_version::HttpTransportVersion;
#[cfg(feature = "resilience")]
pub use http_server::{
    HttpRequest, read_request, serve_admin, write_response,
};
#[cfg(all(feature = "resilience", feature = "rest", feature = "tls"))]
pub use https_server::serve_https;
#[cfg(feature = "resilience")]
pub use request_hooks::{ErrorRecoveryChain, GuardOutcome, dispatch_with_hooks};
pub use route_policies::RoutePolicies;
#[cfg(feature = "resilience")]
pub use route_policies::{CsrfEnforcement, RoutePolicy, RouteTable};
pub use mcp::{
    JsonRpcErrorCode, McpOriginGuard, ToolAccess, ToolCallKind, ToolPolicy,
    is_jsonrpc_notification,
};
#[cfg(feature = "mcp")]
pub use mcp_adapter::{EchoToolHandler, McpAdapter, McpResult, ToolHandler, fuzz_parse_mcp};
pub use mux::{
    adapter_boot_order, adapter_shutdown_order, fuzz_parse_mux, sniff_preface,
    DatagramProtocolAdapter, DetectedProtocol, HttpAdapterResponse,
    HttpProtocolAdapter, IncrementalSniffer, MatchPriority, PrefixedIo, ProbeScope, ProbeState,
    ProtocolMux,
    SniffDecision, StreamProtocolAdapter, StreamResponse,
};
pub use mux::invoke_operation_pipeline;
pub use mux_guard::{GoAwayFrame, RapidResetGuard};
#[cfg(feature = "udp")]
pub use mux_udp::UdpEchoAdapter;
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
pub use orion_transport_rest::{ServerTlsConfig, TlsMinVersion};
#[cfg(all(feature = "resilience", feature = "auth"))]
pub use pipeline_auth::{RoleRouteGuard, RouterAuthHook};
#[cfg(feature = "resilience")]
pub use pipeline::{AuthHook, RouteGuard, Pipeline};
#[cfg(feature = "resilience")]
pub use pipeline_hooks::StageHook;
#[cfg(feature = "resilience")]
pub use pipeline_request::PipelineRequest;
pub use reload::{
    fn_source, invalid_reload, run_reload_loop, FnReloadSource, ReloadOutcome, ReloadSignal,
    ReloadSource, Reloadable, SignalReceiver,
};
pub use server_config::{HostSettings, ServerListener, ServerTimeouts, TlsPaths};
pub use deterministic::order_jobs_for_tick;
pub use test_client::TestClient;
#[cfg(feature = "udp")]
pub use mux_udp::UdpGuardedAdapter;
pub use udp::UdpAntiAmplificationGuard;
#[cfg(any(feature = "wss", feature = "grpc"))]
pub use wire_session::{DecodesWireFrames, WireSession, WireSignal};
#[cfg(feature = "grpc")]
pub use wire_session::GrpcWireDecoder;
#[cfg(feature = "wss")]
pub use wire_session::WssWireDecoder;
