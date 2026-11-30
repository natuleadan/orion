//! Ergonomic facade, `ProtocolMux`, SSRF-guarded outbound clients, UDS peer credentials, and isolated `TestHarness`.

pub mod admission;
pub mod audit_bridge;
pub mod bidi_session;
#[cfg(feature = "resilience")]
pub mod builder;
pub mod client;
#[cfg(feature = "toml-config")]
pub mod config_reload;
#[cfg(feature = "rest-formats")]
pub mod formats;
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
pub mod harness;
#[cfg(feature = "resilience")]
pub mod http_server;
pub mod mcp;
#[cfg(feature = "mcp")]
pub mod mcp_adapter;
pub mod mux;
pub mod mux_dispatch;
pub mod mux_guard;
#[cfg(feature = "udp")]
pub mod mux_udp;
#[cfg(feature = "uds")]
pub mod uds;
#[cfg(all(feature = "rest", feature = "tls"))]
pub mod tls_wiring;
#[cfg(feature = "resilience")]
pub mod transport_profile;
#[cfg(feature = "resilience")]
pub mod pipeline;
#[cfg(feature = "resilience")]
pub mod pipeline_edge;
#[cfg(all(test, feature = "resilience"))]
mod pipeline_edge_tests;
#[cfg(feature = "resilience")]
pub mod pipeline_hooks;
#[cfg(feature = "resilience")]
pub mod pipeline_request;
#[cfg(all(feature = "resilience", feature = "auth"))]
pub mod pipeline_auth;
pub mod reload;
pub mod test_client;
pub mod udp;
#[cfg(any(feature = "wss", feature = "grpc"))]
pub mod wire_session;

pub use admission::{
    ConnectionAdmission, ConnectionGuard, ProviderVitals, RequestGuard,
};
pub use bidi_session::{BidiCarrier, BidiSession};
#[cfg(feature = "resilience")]
pub use builder::{App, AppBuilder, BindAddress, StartMode};
pub use audit_bridge::AuditBridge;
#[cfg(all(unix, feature = "uds"))]
pub use client::extract_unix_peer_credentials;
#[cfg(feature = "outbound-sse")]
pub use client::SseClient;
pub use client::{ClientTarget, ClientTlsConfig, OutboundHttpClient, PinConfig};
#[cfg(feature = "rest-formats")]
pub use formats::dispatch_formats;
#[cfg(feature = "toml-config")]
pub use config_reload::{
    FlagGateGuard, FileConfigSource, OperationalConfig, apply_config_candidate,
    parse_operational_config, run_config_reload_loop,
};
#[cfg(feature = "http3")]
pub use h3_adapter::H3ProtocolAdapter;
pub use harness::{
    EventRecorder, HarnessRedirectPolicy, HarnessResponse, PolicyMatrix, TestHarness, TestMesh,
    TokenForger,
};
#[cfg(feature = "resilience")]
pub use http_server::{read_request, serve_admin, write_response};
pub use mcp::{
    JsonRpcErrorCode, McpOriginGuard, ToolAccess, ToolCallKind, ToolPolicy,
    is_jsonrpc_notification,
};
#[cfg(feature = "mcp")]
pub use mcp_adapter::{EchoToolHandler, McpAdapter, McpResult, ToolHandler, fuzz_parse_mcp};
pub use mux::{
    adapter_boot_order, adapter_shutdown_order, fuzz_parse_mux, sniff_preface,
    DatagramProtocolAdapter, DetectedProtocol, HttpAdapterResponse,
    HttpProtocolAdapter, IncrementalSniffer, MatchPriority, PrefixedIo, ProbeState, ProtocolMux,
    SniffDecision, StreamProtocolAdapter, StreamResponse,
};
pub use mux::invoke_operation_pipeline;
pub use mux_guard::{GoAwayFrame, RapidResetGuard};
#[cfg(feature = "udp")]
pub use mux_udp::UdpEchoAdapter;
#[cfg(feature = "resilience")]
pub use transport_profile::{TransportFamily, TransportProfile, has_parity_stages};
#[cfg(feature = "uds")]
pub use uds::{UnixBindingSupport, binding_support};
#[cfg(all(feature = "rest", feature = "tls"))]
pub use tls_wiring::{PemReloadSource, TlsReloadBridge, run_tls_reload_loop};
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
