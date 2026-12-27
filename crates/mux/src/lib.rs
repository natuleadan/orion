#![doc = include_str!("../README.md")]

pub mod mux;
pub mod net_consts;
pub mod mux_dispatch;
pub mod mux_guard;
#[cfg(feature = "udp")]
pub mod mux_udp;
pub mod peer_auth;
pub mod http_util;
pub mod udp;
pub mod http_request;
pub mod http_version;
pub use http_version::{HttpTransportVersion, TransportSecurity};

pub use net_consts::{NET_TCP, NET_TCP4, NET_TCP6, NET_UDP, NET_UDP4, NET_UDP6, NET_UNIX};
pub use peer_auth::UdsPeerPolicy;
pub use http_request::HttpRequest;
pub use mux::{
    adapter_boot_order, adapter_shutdown_order, fuzz_parse_mux, sniff_preface,
    DatagramProtocolAdapter, DetectedProtocol, HttpAdapterResponse,
    HttpProtocolAdapter, IncrementalSniffer, MatchPriority, PrefixedIo, ProbeScope, ProbeState,
    ProtocolMux,
    SniffDecision, StreamProtocolAdapter, StreamResponse,
};
pub use mux_guard::{GoAwayFrame, RapidResetGuard};
#[cfg(feature = "udp")]
pub use mux_udp::UdpEchoAdapter;
#[cfg(feature = "udp")]
pub use mux_udp::UdpGuardedAdapter;
pub use udp::UdpAntiAmplificationGuard;
#[cfg(all(unix, feature = "uds"))]
pub use peer_auth::extract_unix_peer_credentials;
