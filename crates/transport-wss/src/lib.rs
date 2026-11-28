//! Pure Rust RFC 6455/8441 WebSocket frame codec (`#![no_std]`/`wasm32`-safe), `RoomHub`, and `WssClient`.

#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod codec;
#[cfg(feature = "std")]
pub mod hub;

pub use codec::{
    WssError, WssFrame, WssFrameCodec, WssOpcode, compute_accept_key, fuzz_parse_wss,
};
#[cfg(feature = "std")]
pub use hub::{RoomHub, WssClient};
