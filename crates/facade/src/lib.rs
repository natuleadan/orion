//! Ergonomic facade, SSRF-guarded outbound clients, UDS peer credentials, and isolated `TestHarness`.

pub mod client;
pub mod harness;

#[cfg(unix)]
pub use client::extract_unix_peer_credentials;
#[cfg(feature = "outbound-sse")]
pub use client::SseClient;
pub use client::{ClientTarget, ClientTlsConfig, OutboundHttpClient, PinConfig};
pub use harness::TestHarness;
