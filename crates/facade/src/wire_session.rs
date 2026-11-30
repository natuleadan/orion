//! Wire-frame adapters applying decoded peer frames to a bidirectional session.
//!
//! Decoding and cancellation happen here so callers never have to translate a
//! peer frame into session state by hand.

use orion_contracts::Priority;
use orion_runtime::RuntimeError;

use crate::bidi_session::BidiCarrier;
use crate::bidi_session::BidiSession;

/// Actionable signal decoded from one peer frame.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "closed wire signal taxonomy")]
pub enum WireSignal<T> {
    /// Inbound payload with its lane priority.
    Data {
        /// Decoded payload.
        item: T,
        /// Reliable or volatile lane.
        priority: Priority,
    },
    /// Peer requested cooperative cancellation.
    Close,
}

/// Decodes wire bytes into session signals.
pub trait DecodesWireFrames<T> {
    /// Returns the signal carried by one frame, if any.
    fn decode_frame(&self, bytes: &[u8]) -> Option<WireSignal<T>>;
}

/// Session wired to a decoder; inbound bytes are applied without caller help.
#[derive(Debug)]
pub struct WireSession<T, C, D>
where
    C: BidiCarrier,
{
    session: BidiSession<T, C>,
    decoder: D,
}

impl<T, C, D> WireSession<T, C, D>
where
    C: BidiCarrier,
{
    /// Attaches `decoder` to `session`.
    #[must_use]
    pub const fn new(session: BidiSession<T, C>, decoder: D) -> Self {
        Self { session, decoder }
    }

    /// Returns the underlying session.
    #[must_use]
    pub const fn session(&self) -> &BidiSession<T, C> {
        &self.session
    }

    /// Returns the underlying session for queue operations.
    #[must_use]
    pub const fn session_mut(&mut self) -> &mut BidiSession<T, C> {
        &mut self.session
    }
}

impl<T, C, D> WireSession<T, C, D>
where
    C: BidiCarrier,
    D: DecodesWireFrames<T>,
{
    /// Decodes `bytes` and applies the resulting signal to the session.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError`] when the session is cancelled or its queue is full.
    pub fn ingest_wire(&mut self, bytes: &[u8], now_ms: u64) -> Result<usize, RuntimeError> {
        let Some(signal) = self.decoder.decode_frame(bytes) else {
            return Ok(0);
        };
        match signal {
            WireSignal::Data { item, priority } => {
                self.session.ingest_frame(item, priority, now_ms)?;
            }
            WireSignal::Close => self.session.ingest_close(),
        }
        Ok(1)
    }
}

#[cfg(feature = "wss")]
mod wss {
    use orion_contracts::Priority;
    use orion_transport_wss::{WssFrameCodec, WssOpcode, WssRole};

    use super::{DecodesWireFrames, WireSignal};

    /// Decodes RFC 6455 text and close frames.
    #[derive(Debug, Clone, Copy)]
    pub struct WssWireDecoder {
        codec: WssFrameCodec,
    }

    impl WssWireDecoder {
        /// Creates a decoder for the given endpoint role.
        #[must_use]
        pub const fn new(role: WssRole, max_frame_bytes: usize) -> Self {
            Self {
                codec: WssFrameCodec::new(role, max_frame_bytes),
            }
        }
    }

    impl DecodesWireFrames<String> for WssWireDecoder {
        fn decode_frame(&self, bytes: &[u8]) -> Option<WireSignal<String>> {
            let (frame, _) = self.codec.decode(bytes).ok()?;
            match frame.opcode {
                WssOpcode::Text => Some(WireSignal::Data {
                    item: String::from_utf8_lossy(&frame.payload).into_owned(),
                    priority: Priority::Bulk,
                }),
                WssOpcode::Close => Some(WireSignal::Close),
                _ => None,
            }
        }
    }
}

#[cfg(feature = "grpc")]
mod grpc {
    use orion_contracts::Priority;
    use orion_transport_grpc::{GrpcStatus, decode_grpc_frame};

    use super::{DecodesWireFrames, WireSignal};

    /// Decodes gRPC data frames and a surrogate textual `grpc-status` trailer.
    #[derive(Debug, Clone, Copy)]
    pub struct GrpcWireDecoder {
        max_bytes: usize,
    }

    impl GrpcWireDecoder {
        /// Creates a decoder bounded by `max_bytes`.
        #[must_use]
        pub const fn new(max_bytes: usize) -> Self {
            Self { max_bytes }
        }
    }

    impl DecodesWireFrames<String> for GrpcWireDecoder {
        fn decode_frame(&self, bytes: &[u8]) -> Option<WireSignal<String>> {
            if let Ok((_, payload)) = decode_grpc_frame(bytes, self.max_bytes) {
                return Some(WireSignal::Data {
                    item: String::from_utf8_lossy(payload).into_owned(),
                    priority: Priority::Bulk,
                });
            }
            let status = bytes
                .split(|byte| *byte == b'\n')
                .filter_map(|line| core::str::from_utf8(line).ok())
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    (name.trim().eq_ignore_ascii_case("grpc-status"))
                        .then(|| value.trim().parse::<u8>().ok())
                        .flatten()
                })?;
            (status == GrpcStatus::Cancelled.as_u8()).then_some(WireSignal::Close)
        }
    }
}

#[cfg(feature = "wss")]
pub use wss::WssWireDecoder;
#[cfg(feature = "grpc")]
pub use grpc::GrpcWireDecoder;
