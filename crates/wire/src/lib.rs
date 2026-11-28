//! Portable `#![no_std]` wire protocol: LEB128/ZigZag/COBS/CRC32C, `Envelope`, `Reassembler`, and `BoundedRingQueue`.

#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod codec;
pub mod envelope;
pub mod error;
pub mod reassembler;

#[cfg(feature = "framing-cobs")]
pub use codec::{cobs_decode, cobs_encode};
pub use codec::{
    MAX_TLV_DEPTH, TlvWireType, crc32c, decode_varint_u32, decode_varint_u64, encode_varint_u64,
    validate_tlv_slice, zigzag_decode_i64, zigzag_encode_i64,
};
#[cfg(feature = "hmac")]
pub use codec::frame_hmac;
pub use envelope::{Envelope, FrameClass, ReplayWindow64, WireStatus};
pub use error::WireError;
#[cfg(feature = "alloc")]
pub use reassembler::BoundedRingQueue;
pub use reassembler::{
    FeedOutcome, FramingMode, Reassembler, ReassemblerState, fuzz_parse_wire,
};
