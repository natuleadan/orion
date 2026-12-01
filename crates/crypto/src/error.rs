//! Error types for `orion-crypto`.

use core::fmt;

/// Errors returned by cryptographic operations in `orion-crypto`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CryptoError {
    /// Provided key length does not match the algorithm requirement.
    InvalidKeyLength,
    /// Provided nonce length does not match the algorithm requirement.
    InvalidNonceLength,
    /// Authentication tag verification failed.
    InvalidTag,
    /// Ciphertext or envelope is truncated or structurally invalid.
    InvalidCiphertext,
    /// Envelope version byte is not supported.
    UnsupportedVersion(u8),
    /// Envelope key identifier does not match any active or previous key.
    KeyMismatch {
        /// Active key identifier expected by the cipher.
        expected: u32,
        /// Key identifier found in the envelope header.
        actual: u32,
    },
    /// Envelope key identifier is below the minimum accepted key identifier.
    DowngradeRejected {
        /// Minimum key identifier accepted by policy.
        minimum: u32,
        /// Key identifier found in the envelope header.
        actual: u32,
    },
    /// Wrapped data encryption key in a `0x02` envelope is invalid.
    InvalidWrappedKey,
    /// Requested output length or buffer size is invalid.
    InvalidLength,
    /// Input is not valid canonical Base64 or Base64url.
    InvalidBase64,
    /// Digest chain verification detected tampering or mismatch.
    ChainTampered,
    /// Associated data segment exceeds maximum encodable `u32` length.
    AadOverflow,
    /// Presented SPKI pin does not match the derived certificate fingerprint.
    PinMismatch,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidKeyLength => f.write_str("invalid cryptographic key length"),
            Self::InvalidNonceLength => f.write_str("invalid cryptographic nonce length"),
            Self::InvalidTag => f.write_str("authentication tag verification failed"),
            Self::InvalidCiphertext => f.write_str("invalid or truncated ciphertext envelope"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported envelope version: 0x{v:02x}"),
            Self::KeyMismatch { expected, actual } => {
                write!(f, "unknown key id {actual} (active key id is {expected})")
            }
            Self::DowngradeRejected { minimum, actual } => {
                write!(f, "key id {actual} rejected below minimum {minimum}")
            }
            Self::InvalidWrappedKey => f.write_str("invalid wrapped data encryption key"),
            Self::InvalidLength => f.write_str("invalid buffer or output length"),
            Self::InvalidBase64 => f.write_str("invalid canonical base64 encoding"),
            Self::ChainTampered => f.write_str("digest chain verification failed"),
            Self::AadOverflow => f.write_str("associated data segment exceeds u32::MAX"),
            Self::PinMismatch => f.write_str("spki pin does not match certificate fingerprint"),
        }
    }
}

impl core::error::Error for CryptoError {}
