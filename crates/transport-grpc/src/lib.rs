//! HTTP/2 gRPC transport adapter with 17 status codes, streaming, interceptors, reflection, and `GrpcClient`.

pub mod frame;
#[cfg(feature = "wire-gateway")]
pub mod gateway;
#[cfg(feature = "wire-gateway")]
pub mod gateway_schema;
pub mod proto;
pub mod status;
pub mod stream;
#[cfg(feature = "tls")]
pub mod tls;

#[cfg(feature = "compression")]
pub use frame::{decode_grpc_gzip_frame, encode_grpc_gzip_frame};
pub use frame::{
    DEFAULT_MAX_GRPC_MESSAGE_BYTES, GrpcCompression, GrpcHttpProtocol, MAX_BIN_METADATA_BYTES,
    build_trailers_only_headers, decode_grpc_frame, encode_grpc_frame, reject_http1_grpc,
    validate_grpc_metadata,
};
#[cfg(feature = "wire-gateway")]
pub use gateway::{
    CreditFlowController, GatewayCallMeta, GatewayMux, GatewayOperation, MAX_GATEWAY_HEADER_BYTES,
    MAX_GATEWAY_HEADERS, WireGateway,
};
#[cfg(feature = "wire-gateway")]
pub use gateway_schema::{translate_json_to_tlv, translate_tlv_to_json};
pub use proto::render_proto_package;
pub use status::{GrpcStatus, decode_status_details_bin, encode_status_details_bin};
#[cfg(feature = "reflection")]
pub use stream::GrpcReflectionRegistry;
#[cfg(feature = "outbound-grpc")]
pub use stream::LocalGrpcTransport;
pub use stream::{
    GrpcClient, GrpcInterceptor, GrpcStream, GrpcStreamMode, TraceparentInterceptor,
    parse_grpc_timeout_ms,
};
#[cfg(feature = "tls")]
pub use tls::{GrpcPeerIdentity, GrpcTlsConfig};

/// Fuzz-target entry helper for `fuzz_grpc_frames`.
pub fn fuzz_parse_grpc(data: &[u8]) {
    let _ = decode_grpc_frame(data, DEFAULT_MAX_GRPC_MESSAGE_BYTES);
}
