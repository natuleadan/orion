//! Error types for `orion-pq`.

use core::fmt;

/// Errors returned by post-quantum and hybrid operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PqError {
    /// Provided key or scalar length does not match the algorithm requirement.
    InvalidLength,
    /// Key agreement produced the all-zero secret (small-order input).
    AllZeroSharedSecret,
    /// Decapsulation failed (ciphertext rejected, fail-closed without detail).
    DecapsulationFailed,
    /// Signature verification failed (fail-closed without detail).
    InvalidSignature,
    /// Entropy source could not provide the requested bytes.
    RandomnessExhausted,
    /// Encoded key contains an out-of-range or inconsistent field.
    InvalidEncoding,
}

impl fmt::Display for PqError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength => formatter.write_str("invalid key length"),
            Self::AllZeroSharedSecret => {
                formatter.write_str("key agreement produced all-zero secret")
            }
            Self::DecapsulationFailed => formatter.write_str("decapsulation failed"),
            Self::InvalidSignature => formatter.write_str("invalid signature"),
            Self::RandomnessExhausted => formatter.write_str("randomness exhausted"),
            Self::InvalidEncoding => formatter.write_str("invalid key encoding"),
        }
    }
}

impl core::error::Error for PqError {}
