#![doc = include_str!("../README.md")]

pub mod clock;
pub mod envelope;
pub mod frame;
pub mod lifecycle;
#[cfg(feature = "wire-gateway")]
pub mod gateway;
#[cfg(feature = "wire-gateway")]
pub mod gateway_schema;
pub mod proto;
pub mod status;
pub mod status_details;
pub mod status_wire;
pub mod stream;
pub mod client_ext;
pub mod grpc_health;
pub mod grpc_resilience;
pub mod metadata;
pub mod discovery;
pub mod discovery_watch;
pub mod ext_authz;
mod ext_authz_codec;
pub mod typed;
#[cfg(feature = "tls")]
pub mod tls;

pub use clock::SystemMonotonicClock;
#[cfg(feature = "compression")]
pub use frame::{decode_grpc_gzip_frame, encode_grpc_gzip_frame};
pub use frame::{
    DEFAULT_MAX_GRPC_MESSAGE_BYTES, GrpcCompression, GrpcHttpProtocol, MAX_BIN_METADATA_BYTES,
    build_trailers_only_headers, decode_grpc_frame, encode_grpc_frame, reject_http1_grpc,
    validate_grpc_metadata, validate_grpc_metadata_with_limit,
};
#[cfg(feature = "wire-gateway")]
pub use gateway::{
    CreditFlowController, GatewayCallMeta, GatewayMux, GatewayOperation, MAX_GATEWAY_HEADER_BYTES,
    MAX_GATEWAY_HEADERS, WireGateway,
};
#[cfg(feature = "wire-gateway")]
pub use gateway_schema::{translate_json_to_tlv, translate_tlv_to_json};
pub use discovery_watch::{DynamicEndpointWatcher, MethodTimeouts, select_subset};
pub use ext_authz::{
    AuthorizationChecker, ExtAuthzDecision, ExtAuthzHttpRequest, ExtAuthzService, HeaderGateChecker,
    RequiredHeader, decode_check_request, decode_check_response, encode_check_request,
    encode_check_response,
};
#[cfg(any(
    feature = "k8s-discovery",
    feature = "wire-gateway",
    feature = "compression"
))]
pub use discovery_watch::{parse_etcd_range_addresses, parse_k8s_endpoint_slice_addresses};
pub use proto::render_proto_package;
pub use envelope::{EnvelopeLimits, GrpcDeframer, GrpcWireEncoding};
pub use lifecycle::{CallLifecycle, RpcStreamStage, CancelReason, DeadlineRegistry, parse_grpc_timeout_ns};
pub use status::{GrpcStatus, decode_status_details_bin, encode_status_details_bin};
pub use status_details::{StatusDetails, decode_status_details, encode_status_details};
pub use status_wire::{
    decode_grpc_message, encode_grpc_message, parse_wire_grpc_status, resolve_grpc_response_status,
    status_from_h2_reset, status_from_http_code,
};
#[cfg(feature = "reflection")]
pub use stream::{GrpcReflectionRegistry, ServiceDescriptor};
pub use grpc_health::{GrpcHealthService, GrpcHealthStatus, ServicingStatus};
#[cfg(feature = "outbound-grpc")]
pub use stream::LocalGrpcTransport;
pub use stream::{
    DEFAULT_INTERCEPTOR_CHAIN, GrpcClient, GrpcInterceptor, GrpcInterceptorChain, GrpcStream,
    GrpcStreamMode, TraceparentInterceptor, parse_grpc_timeout_ms,
};
pub use grpc_resilience::GrpcResilience;
pub use metadata::{GrpcMetadata, MetadataEntry};
pub use grpc_health::HealthWatcher;
pub use discovery::{DirectEndpointResolver, DnsEndpointResolver, EndpointResolver, ServiceRegistryPort};
pub use typed::{
    GrpcClientRegistry, GrpcDynService, GrpcService, GrpcServiceInvoker, RegistryTransport,
    TypedGrpcClient, TypedGrpcRegistry,
};
#[cfg(feature = "tls")]
pub use tls::{GrpcPeerIdentity, GrpcTlsConfig};

/// Fuzz-target entry helper for `fuzz_grpc_frames`.
pub fn fuzz_parse_grpc(data: &[u8]) {
    let _ = decode_grpc_frame(data, DEFAULT_MAX_GRPC_MESSAGE_BYTES);
}

/// Fuzz-target entry helper for `fuzz_grpc_gateway` (TLV <-> JSON translation).
#[cfg(feature = "wire-gateway")]
pub fn fuzz_parse_gateway(data: &[u8]) {
    use orion_contracts::{
        FieldDescriptor, Presence, PrimitiveKind, ProjectionRole, SchemaDescriptor, SchemaNode,
        Sensitivity, UnknownFieldsPolicy,
    };
    static NODE: SchemaNode = SchemaNode::Primitive(PrimitiveKind::Str);
    static FIELDS: [FieldDescriptor; 1] = [FieldDescriptor {
        name: "msg",
        alias: None,
        schema: &NODE,
        presence: Presence::Required,
        sensitivity: Sensitivity::Normal,
        constraints: &[],
        default_value: None,
        min_role: ProjectionRole::Public,
    }];
    static SCHEMA: SchemaDescriptor = SchemaDescriptor {
        name: "FuzzDto",
        unknown_fields: UnknownFieldsPolicy::Reject,
        fields: &FIELDS,
    };
    let _ = translate_tlv_to_json(data, &SCHEMA);
    let _ = translate_json_to_tlv(data, &SCHEMA);
}
