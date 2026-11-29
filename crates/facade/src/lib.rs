//! Ergonomic facade, `ProtocolMux`, SSRF-guarded outbound clients, UDS peer credentials, and isolated `TestHarness`.

pub mod client;
#[cfg(feature = "data")]
pub mod data {
    //! Opt-in data-layer contracts, unit-of-work, ledger, and outbox re-exports.
    pub use orion_data::{
        CrudOperation, CrudPolicy, DataValue, DriverKind, DriverPort, DriverRow, FilterExpr,
        FilterOp, InMemoryDriver, InMemoryLedger, InMemoryOutbox, InMemoryUnitOfWork,
        OutboxContract, OutboxRecord, OutboxStatus, Projection, QuerySpec, SortDirection,
        SortSpec, StandardErrorTranslator, TableContract,
    };
}
#[cfg(feature = "http3")]
pub mod h3_adapter;
pub mod harness;
pub mod mcp;
pub mod mux;
pub mod test_client;

#[cfg(unix)]
pub use client::extract_unix_peer_credentials;
#[cfg(feature = "outbound-sse")]
pub use client::SseClient;
pub use client::{ClientTarget, ClientTlsConfig, OutboundHttpClient, PinConfig};
#[cfg(feature = "http3")]
pub use h3_adapter::H3ProtocolAdapter;
pub use harness::{
    EventRecorder, HarnessRedirectPolicy, HarnessResponse, PolicyMatrix, TestHarness, TestMesh,
    TokenForger,
};
pub use test_client::TestClient;
pub use mcp::{
    JsonRpcErrorCode, McpOriginGuard, ToolAccess, ToolCallKind, ToolPolicy,
    is_jsonrpc_notification,
};
pub use mux::{
    DatagramProtocolAdapter, DetectedProtocol, GoAwayFrame, HttpProtocolAdapter,
    IncrementalSniffer, MatchPriority, PrefixedIo, ProbeState, ProtocolMux, RapidResetGuard,
    SniffDecision, StreamProtocolAdapter, UdpAntiAmplificationGuard, adapter_boot_order,
    adapter_shutdown_order, fuzz_parse_mux, invoke_operation_pipeline, sniff_preface,
};
