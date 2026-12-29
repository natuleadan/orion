#![doc = include_str!("../README.md")]

#[cfg(feature = "http3")]
pub mod h3_adapter;
#[cfg(feature = "wire-gateway")]
pub mod gateway;
pub mod bidi_session;
pub mod mcp;
#[cfg(feature = "mcp")]
pub mod mcp_adapter;
#[cfg(feature = "mcp")]
pub mod mcp_protocol;
#[cfg(feature = "mcp-stdio")]
pub mod mcp_stdio;
#[cfg(any(feature = "wss", feature = "grpc"))]
pub mod wire_session;

pub use bidi_session::{BidiCarrier, BidiSession};
#[cfg(feature = "http3")]
pub use h3_adapter::H3ProtocolAdapter;
#[cfg(feature = "wire-gateway")]
pub use gateway::{GatewayOperation, GrpcStatus, WireGateway, gateway_rest_to_tlv, gateway_tlv_to_rest, translate_json_to_tlv, translate_tlv_to_json};
pub use mcp::{
    JsonRpcErrorCode, McpOriginGuard, ToolAccess, ToolCallKind, ToolPolicy,
    is_jsonrpc_notification,
};
#[cfg(feature = "mcp")]
pub use mcp_adapter::{
    EchoToolHandler, McpAdapter, McpPrompt, McpResource, McpResult, ToolHandler, fuzz_parse_mcp,
};
#[cfg(feature = "mcp")]
pub use mcp_protocol::{
    ERROR_UNSUPPORTED_PROTOCOL_VERSION, McpProtocolVersion, negotiate_protocol_version,
    render_server_discover,
};
#[cfg(feature = "mcp-stdio")]
pub use mcp_stdio::{DEFAULT_MAX_STDIO_LINE_BYTES, serve_stdio_ndjson};
#[cfg(any(feature = "wss", feature = "grpc"))]
pub use wire_session::{DecodesWireFrames, WireSession, WireSignal};
#[cfg(feature = "grpc")]
pub use wire_session::GrpcWireDecoder;
#[cfg(feature = "wss")]
pub use wire_session::WssWireDecoder;
pub use orion_mux::peer_auth;
pub use orion_mux::http_request;
pub use orion_mux::http_util;
