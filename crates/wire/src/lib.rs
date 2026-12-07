//! Portable `#![no_std]` wire protocol: LEB128/ZigZag/COBS/CRC, `Envelope`, `Reassembler`, and `BoundedRingQueue`.

#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod codec;
pub mod envelope;
pub mod error;
#[cfg(feature = "pq")]
pub mod hybrid;
pub mod reassembler;
pub mod replay;

#[cfg(feature = "framing-cobs")]
pub use codec::{cobs_decode, cobs_encode};
#[cfg(feature = "hmac")]
pub use codec::{frame_hmac, verify_frame_hmac};
pub use codec::{
    MAX_TLV_DEPTH, TlvWireType, append_crc16, append_crc32c, crc16_ccitt, crc32c,
    decode_varint_u32, decode_varint_u64, encode_varint_u64, validate_tlv_slice,
    validate_tlv_utf8_string, verify_crc16, verify_crc32c, zigzag_decode_i64, zigzag_encode_i64,
};
pub use envelope::{
    Envelope, FrameClass, MAX_METADATA_BYTES, MAX_METADATA_ENTRIES, WireStatus,
    encode_bounded_metadata, validate_bounded_metadata,
};
pub use error::WireError;
#[cfg(feature = "pq")]
pub use hybrid::{ClientHello, ClientState, ServerHello, SessionKeys};
#[cfg(feature = "alloc")]
pub use reassembler::{BoundedRingQueue, QueueOverflowPolicy};
pub use reassembler::{
    FeedOutcome, FramingMode, Reassembler, ReassemblerState, fuzz_parse_wire,
};
pub use replay::ReplayWindow64;
#[cfg(feature = "hmac")]
pub use replay::SignedProtocolManifest;
