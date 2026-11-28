//! Length-prefixed Associated Authenticated Data (AAD) builder.

use alloc::vec::Vec;

use crate::error::CryptoError;

/// Constructs unambiguous, collision-free AAD by length-prefixing every segment
/// with its 4-byte big-endian length.
///
/// This guarantees that `["ab", "c"]` and `["a", "bc"]` never serialize to the
/// same byte sequence.
///
/// # Examples
///
/// ```
/// use orion_crypto::AadBuilder;
///
/// let mut a = AadBuilder::new();
/// a.push_segment(b"ab").unwrap().push_segment(b"c").unwrap();
///
/// let mut b = AadBuilder::new();
/// b.push_segment(b"a").unwrap().push_segment(b"bc").unwrap();
///
/// assert_ne!(a.as_bytes(), b.as_bytes());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AadBuilder {
    buf: Vec<u8>,
}

impl AadBuilder {
    /// Creates an empty `AadBuilder`.
    pub const fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Appends a length-prefixed byte segment (`u32::to_be_bytes` + `segment`).
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::AadOverflow`] if `segment.len() > u32::MAX`.
    pub fn push_segment(&mut self, segment: &[u8]) -> Result<&mut Self, CryptoError> {
        let len = u32::try_from(segment.len()).map_err(|_overflow| CryptoError::AadOverflow)?;
        self.buf.extend_from_slice(&len.to_be_bytes());
        self.buf.extend_from_slice(segment);
        Ok(self)
    }

    /// Appends a length-prefixed big-endian `u32` segment.
    pub fn push_u32(&mut self, value: u32) -> &mut Self {
        self.buf.extend_from_slice(&4_u32.to_be_bytes());
        self.buf.extend_from_slice(&value.to_be_bytes());
        self
    }

    /// Appends a length-prefixed big-endian `u64` segment.
    pub fn push_u64(&mut self, value: u64) -> &mut Self {
        self.buf.extend_from_slice(&8_u32.to_be_bytes());
        self.buf.extend_from_slice(&value.to_be_bytes());
        self
    }

    /// Returns the encoded AAD bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    /// Consumes the builder and returns the encoded AAD vector.
    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }
}

/// Builds canonical envelope AAD binding `version || key_id || nonce || user_aad`.
///
/// # Errors
///
/// Returns [`CryptoError::AadOverflow`] if `nonce` or `user_aad` exceeds `u32::MAX`.
pub(crate) fn build_envelope_aad(
    version: u8,
    key_id: u32,
    nonce: &[u8],
    user_aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let mut builder = AadBuilder::new();
    builder
        .push_segment(&[version])?
        .push_u32(key_id)
        .push_segment(nonce)?
        .push_segment(user_aad)?;
    Ok(builder.into_bytes())
}
