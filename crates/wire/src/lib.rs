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
pub mod backoff;
#[cfg(feature = "pq")]
pub mod confirm;
#[cfg(feature = "pq")]
pub mod cookie;
#[cfg(feature = "pq")]
pub mod handshake_state;
#[cfg(feature = "pq")]
pub mod hybrid;
#[cfg(feature = "pq")]
pub mod key_schedule;
#[cfg(feature = "pq")]
pub mod session;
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
    encode_bounded_metadata, encode_bounded_metadata_with_limits, validate_bounded_metadata_with_limits, MetadataLimits, validate_bounded_metadata,
};
#[cfg(feature = "pq")]
pub use backoff::{BackoffPolicy, next_delay_ms, next_delay_ms_with_policy};
pub use error::WireError;
#[cfg(feature = "pq")]
pub use backoff::RetransmitPolicy;
#[cfg(feature = "pq")]
pub use confirm::ClientConfirm;
#[cfg(feature = "pq")]
pub use handshake_state::{HandshakePolicy, PolicyFinish, confirm_close};
#[cfg(feature = "pq")]
pub use hybrid::{
    ClientHello, ClientState, ServerHello, SessionKeys, finish, finish_with_policy,
    finish_with_role, respond, respond_with_policy, respond_with_role, start, start_with_role,
};
#[cfg(feature = "pq")]
pub use key_schedule::{
    DEFAULT_REKEY_INTERVAL_MS, rekey, rekey_due, rekey_fresh, session_id, transcript_hash,
    transcript_hash_for, transcript_hash_roles,
};
#[cfg(feature = "pq")]
pub use session::{PqSession, PqSessionConfig, SessionRole, SessionState};
#[cfg(feature = "alloc")]
pub use reassembler::{BoundedRingQueue, QueueOverflowPolicy};
pub use reassembler::{
    FeedOutcome, FramingMode, Reassembler, ReassemblerState, fuzz_parse_wire,
};
pub use replay::ReplayWindow64;
#[cfg(feature = "hmac")]
pub use replay::SignedProtocolManifest;
