#![doc = include_str!("../README.md")]

pub use orion_runtime::audit_bridge;
pub mod client;
pub mod client_interceptors;
pub(crate) mod client_fetch;
pub mod client_fetch_io;
pub mod endpoint_client;
pub use endpoint_client::endpoint_request_descriptor;
#[cfg(feature = "batch")]
pub mod batch;
#[cfg(feature = "batch")]
pub use batch::{BatchCoalescer, BatchCoalescerConfig, BatchTransportFn};
#[cfg(feature = "outbound-links")]
pub mod links;
#[cfg(feature = "outbound-links")]
pub use links::{
    DedupeLink, LinkChain, NextLink, OutboundCall, OutboundCallKind, OutboundLink, RetryLink,
    RetryLinkConfig, SplitLink, TransportLinkFn,
};
pub mod outbound_cookies;
pub mod request_descriptor;
pub use orion_runtime::dns_guard;
#[cfg(feature = "resilience")]
pub mod resilient_client;
pub mod outbound;

#[cfg(feature = "resilience")]
pub use resilient_client::{ResilientClient, ResilientEndpointPool};
pub use audit_bridge::AuditBridge;
pub use dns_guard::{ProxyUpstreamPolicy, validate_resolved, validate_resolved_policy};
#[cfg(feature = "outbound-sse")]
pub use outbound::SseClient;
pub use client::{ClientTarget, ClientTlsConfig, OutboundDefaults, OutboundHttpClient, OutboundResponse, RedirectPolicy};
pub use client_interceptors::{OutboundRequestDraft, OutboundRequestMutator, OutboundResponseDraft, OutboundResponseMutator};
pub use outbound_cookies::{CookieSetOptions, OutboundCookieStore};
pub use request_descriptor::{OutboundVerb, RequestDescriptor};
pub use outbound::PinConfig;
#[cfg(feature = "outbound-grpc")]
pub use orion_transport_grpc::LocalGrpcTransport;
