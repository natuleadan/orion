//! Sovereign `no_std` simulator for classical requests mapped to quantum-style sampling.
//!
//! The [`QuantumPort`] port accepts typed classical requests and returns deterministic
//! measurement samples. [`DeterministicQuantum`] advances caller-injected entropy with a
//! fixed splitter and needs no external quantum dependency or unsafe fragmentation.

use core::error::Error;
use core::fmt;

use orion_contracts::{Priority, ProtocolVersion};
use orion_wire::{Envelope, FrameClass, WireStatus};

/// Byte length of the fixed portable classical request payload.
pub const PAYLOAD_LEN: usize = 12;

const MAGIC: u8 = 0xA5;
const GAMMA: u64 = 0x9E37_79B9_7F4A_7C15;
const MIX1: u64 = 0xBF58_476D_1CE4_E5B9;
const MIX2: u64 = 0x94D0_49BB_1331_11EB;

/// Failure modes for request encoding, decoding and simulated execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum QuantumError {
    /// The payload does not match the fixed portable request layout.
    InvalidPayloadLength {
        /// Required payload byte count.
        required: usize,
        /// Supplied payload byte count.
        available: usize,
    },
    /// The payload magic marker is absent.
    InvalidMagic,
    /// The operation tag has no matching [`Operation`].
    UnsupportedOperation(u8),
    /// A request with no shots cannot yield a measurement.
    ZeroShots,
    /// The output buffer cannot hold the encoded request payload.
    BufferTooSmall {
        /// Required buffer byte count.
        required: usize,
        /// Supplied buffer byte count.
        available: usize,
    },
}

impl fmt::Display for QuantumError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPayloadLength {
                required,
                available,
            } => write!(
                f,
                "invalid quantum payload length: required {required}, available {available}"
            ),
            Self::InvalidMagic => f.write_str("invalid quantum payload magic"),
            Self::UnsupportedOperation(code) => write!(f, "unsupported quantum operation: {code}"),
            Self::ZeroShots => f.write_str("quantum shots must be positive"),
            Self::BufferTooSmall {
                required,
                available,
            } => write!(f, "quantum buffer too small: required {required}, available {available}"),
        }
    }
}

impl Error for QuantumError {}

/// Simulated operation applied to the classical input word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Operation {
    /// Returns the input word unchanged.
    Identity,
    /// Returns the bitwise complement of the input word.
    Flip,
    /// Rotates the accumulator and folds in an entropy draw.
    Mix,
    /// Returns the entropy draw as the measurement.
    Measure,
}

impl From<Operation> for u8 {
    fn from(value: Operation) -> Self {
        match value {
            Operation::Identity => 0,
            Operation::Flip => 1,
            Operation::Mix => 2,
            Operation::Measure => 3,
        }
    }
}

impl TryFrom<u8> for Operation {
    type Error = QuantumError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Identity),
            1 => Ok(Self::Flip),
            2 => Ok(Self::Mix),
            3 => Ok(Self::Measure),
            other => Err(QuantumError::UnsupportedOperation(other)),
        }
    }
}

/// Typed classical request consumed by [`QuantumPort`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuantumRequest {
    operation: Operation,
    shots: u16,
    input: u64,
}

impl QuantumRequest {
    /// Creates a request from an operation, a shot count and an input word.
    #[must_use]
    pub const fn new(operation: Operation, shots: u16, input: u64) -> Self {
        Self {
            operation,
            shots,
            input,
        }
    }

    /// Returns the requested simulated operation.
    #[must_use]
    pub const fn operation(&self) -> Operation {
        self.operation
    }

    /// Returns the requested shot count.
    #[must_use]
    pub const fn shots(&self) -> u16 {
        self.shots
    }

    /// Returns the classical input word.
    #[must_use]
    pub const fn input(&self) -> u64 {
        self.input
    }

    /// Encodes the request into the fixed portable payload layout.
    ///
    /// # Errors
    ///
    /// Returns [`QuantumError::BufferTooSmall`] when `out` holds fewer than [`PAYLOAD_LEN`] bytes.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, QuantumError> {
        if out.len() < PAYLOAD_LEN {
            return Err(QuantumError::BufferTooSmall {
                required: PAYLOAD_LEN,
                available: out.len(),
            });
        }
        out[0] = MAGIC;
        out[1] = u8::from(self.operation);
        out[2..10].copy_from_slice(&self.input.to_le_bytes());
        out[10..12].copy_from_slice(&self.shots.to_le_bytes());
        Ok(PAYLOAD_LEN)
    }

    /// Decodes a portable payload back into a typed request.
    ///
    /// # Errors
    ///
    /// Returns [`QuantumError`] on a length, magic or operation-tag mismatch.
    pub fn decode(payload: &[u8]) -> Result<Self, QuantumError> {
        if payload.len() != PAYLOAD_LEN {
            return Err(QuantumError::InvalidPayloadLength {
                required: PAYLOAD_LEN,
                available: payload.len(),
            });
        }
        if payload[0] != MAGIC {
            return Err(QuantumError::InvalidMagic);
        }
        let operation = Operation::try_from(payload[1])?;
        let mut input_bytes = [0_u8; 8];
        input_bytes.copy_from_slice(&payload[2..10]);
        let mut shots_bytes = [0_u8; 2];
        shots_bytes.copy_from_slice(&payload[10..12]);
        Ok(Self {
            operation,
            input: u64::from_le_bytes(input_bytes),
            shots: u16::from_le_bytes(shots_bytes),
        })
    }

    /// Builds a request [`Envelope`] for transmission through [`crate::EmbeddedNode`] `tx_frame`.
    ///
    /// # Errors
    ///
    /// Returns [`QuantumError::BufferTooSmall`] when `payload_buf` is too small for [`PAYLOAD_LEN`].
    pub fn to_envelope<'a>(
        &self,
        payload_buf: &'a mut [u8],
        correlation_id: u64,
    ) -> Result<Envelope<'a>, QuantumError> {
        let len = self.encode(payload_buf)?;
        Ok(Envelope {
            version: Envelope::VERSION_1,
            class: FrameClass::Request,
            priority: Priority::Normal,
            extra_flags: 0,
            status: WireStatus::Ok,
            correlation_id,
            service_id: 0,
            method_id: u32::from(u8::from(self.operation)),
            deadline_ms: 0,
            proto_version: ProtocolVersion::CURRENT,
            payload: &payload_buf[..len],
        })
    }
}

/// Deterministic measurement result returned by [`QuantumPort`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuantumResult {
    measurement: u64,
    shots: u16,
    state: u64,
}

impl QuantumResult {
    /// Returns the sampled measurement word.
    #[must_use]
    pub const fn measurement(&self) -> u64 {
        self.measurement
    }

    /// Returns the shot count used for the sample.
    #[must_use]
    pub const fn shots(&self) -> u16 {
        self.shots
    }

    /// Returns the final entropy state after sampling.
    #[must_use]
    pub const fn state(&self) -> u64 {
        self.state
    }
}

/// Portable port that executes typed classical requests on a simulated processor.
///
/// The trait is object-safe, so callers may hold a `dyn QuantumPort` behind a borrow.
pub trait QuantumPort {
    /// Runs `request` and returns a deterministic sample.
    ///
    /// # Errors
    ///
    /// Returns [`QuantumError::ZeroShots`] when the request carries no shots.
    fn execute(&mut self, request: QuantumRequest) -> Result<QuantumResult, QuantumError>;
}

/// Deterministic `no_std` simulator driven only by caller-injected entropy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeterministicQuantum {
    state: u64,
}

impl DeterministicQuantum {
    /// Seeds the simulator with caller-supplied entropy.
    #[must_use]
    pub const fn new(entropy: u64) -> Self {
        Self { state: entropy }
    }

    /// Returns the current entropy state without advancing it.
    #[must_use]
    pub const fn state(&self) -> u64 {
        self.state
    }

    fn draw(&mut self) -> u64 {
        self.state = self.state.wrapping_add(GAMMA);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(MIX1);
        z = (z ^ (z >> 27)).wrapping_mul(MIX2);
        z ^ (z >> 31)
    }
}

impl QuantumPort for DeterministicQuantum {
    fn execute(&mut self, request: QuantumRequest) -> Result<QuantumResult, QuantumError> {
        if request.shots == 0 {
            return Err(QuantumError::ZeroShots);
        }
        let mut measurement = request.input;
        for _ in 0..request.shots {
            let draw = self.draw();
            measurement = match request.operation {
                Operation::Identity => measurement,
                Operation::Flip => !measurement,
                Operation::Mix => measurement.rotate_left(1) ^ draw,
                Operation::Measure => draw,
            };
        }
        Ok(QuantumResult {
            measurement,
            shots: request.shots,
            state: self.state,
        })
    }
}

#[cfg(test)]
mod tests {
    use core::error::Error;

    use orion_contracts::ProtocolVersion;

    use super::{DeterministicQuantum, Operation, QuantumError, QuantumPort, QuantumRequest, PAYLOAD_LEN};
    use crate::EmbeddedNode;

    const SEED: u64 = 0xDEAD_BEEF_CAFE_1234;
    const INPUT: u64 = 0x1234_5678_9ABC_DEF0;
    const EXPECTED: u64 = 0x1791_CBD8_5A74_6738;

    #[test]
    fn portable_frame_round_trip_feeds_deterministic_measurement() {
        let request = QuantumRequest::new(Operation::Mix, 3, INPUT);
        let mut payload = [0_u8; PAYLOAD_LEN];
        let mut tx = EmbeddedNode::<256>::new(ProtocolVersion::CURRENT, 5_000, 0);
        let mut rx = EmbeddedNode::<256>::new(ProtocolVersion::CURRENT, 5_000, 0);

        let envelope = request.to_envelope(&mut payload, 42).expect("envelope");
        let mut wire = [0_u8; 256];
        let written = tx.tx_frame(&envelope, &mut wire).expect("tx frame");
        let (decoded, _) = rx
            .rx_feed(&wire[..written], 10)
            .expect("rx frame")
            .expect("frame");
        assert_eq!(decoded.payload.len(), PAYLOAD_LEN);

        let decoded_request = QuantumRequest::decode(decoded.payload).expect("decode request");
        assert_eq!(decoded_request, request);

        let mut first = DeterministicQuantum::new(SEED);
        let mut second = DeterministicQuantum::new(SEED);
        let a = first.execute(decoded_request).expect("first execute");
        let b = second.execute(decoded_request).expect("second execute");
        assert_eq!(a, b, "equal entropy and request must yield equal samples");
        assert_eq!(
            a.measurement(),
            EXPECTED,
            "portable frame sample must stay deterministic"
        );
        assert_eq!(a.shots(), 3);
    }

    #[test]
    fn zero_shots_and_corrupt_payload_are_typed_errors() {
        let mut quantum = DeterministicQuantum::new(SEED);
        let zero = QuantumRequest::new(Operation::Measure, 0, INPUT);
        assert_eq!(quantum.execute(zero), Err(QuantumError::ZeroShots));

        let mut payload = [0_u8; PAYLOAD_LEN];
        let request = QuantumRequest::new(Operation::Flip, 1, INPUT);
        request.encode(&mut payload).expect("encode");
        payload[0] ^= 0x01;
        assert_eq!(QuantumRequest::decode(&payload), Err(QuantumError::InvalidMagic));
    }

    #[test]
    fn error_contract_is_send_sync_static() {
        fn assert_error<E: Error + Send + Sync + 'static>() {}
        assert_error::<QuantumError>();
    }
}
