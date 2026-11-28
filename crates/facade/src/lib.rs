//! Ergonomic facade, SSRF-guarded outbound clients, UDS peer credentials, and isolated `TestHarness`.

pub mod client;
pub mod harness;
pub mod mux;

#[cfg(unix)]
pub use client::extract_unix_peer_credentials;
#[cfg(feature = "outbound-sse")]
pub use client::SseClient;
pub use client::{ClientTarget, ClientTlsConfig, OutboundHttpClient, PinConfig};
pub use harness::TestHarness;
pub use mux::{
    DatagramProtocolAdapter, DetectedProtocol, HttpProtocolAdapter, MatchPriority, McpOriginGuard,
    RapidResetGuard, SniffDecision, StreamProtocolAdapter, ToolAccess, ToolCallKind, ToolPolicy,
    adapter_boot_order, adapter_shutdown_order, fuzz_parse_mux, sniff_preface,
};
