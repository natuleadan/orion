//! Pure Rust RFC 6455/8441 WebSocket frame codec (`#![no_std]`/`wasm32`-safe), `RoomHub`, and `WssClient`.

#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

#[cfg(feature = "alloc")]
pub mod codec;
#[cfg(feature = "alloc")]
pub mod handshake;
#[cfg(feature = "std")]
pub mod hub;

#[cfg(feature = "alloc")]
pub use codec::{
    WssError, WssFrame, WssFrameCodec, WssMessageReassembler, WssOpcode, WssRole,
    compute_accept_key, fuzz_parse_wss,
};
#[cfg(feature = "alloc")]
pub use handshake::{
    H1UpgradeResponse, H2ConnectResponse, HandshakePolicy, parse_h1_upgrade_request,
    parse_h2_connect_request,
};
#[cfg(feature = "std")]
pub use hub::{RoomHub, WssClient};
