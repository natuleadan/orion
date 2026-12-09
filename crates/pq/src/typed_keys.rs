//! Typed signing and verification keys with length invariants.

use crate::error::PqError;

/// A signing key of a fixed byte length.
#[derive(Clone)]
pub struct SigningKey<const N: usize>([u8; N]);

impl<const N: usize> core::fmt::Debug for SigningKey<N> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("SigningKey([REDACTED])")
    }
}

impl<const N: usize> SigningKey<N> {
    /// Wraps an exact-length signing key.
    #[must_use]
    pub const fn from_array(bytes: [u8; N]) -> Self {
        Self(bytes)
    }

    /// Borrows the raw key bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; N] {
        &self.0
    }
}

impl<const N: usize> TryFrom<&[u8]> for SigningKey<N> {
    type Error = PqError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        let Ok(array) = <[u8; N]>::try_from(bytes) else {
            return Err(PqError::InvalidLength);
        };
        Ok(Self::from_array(array))
    }
}

/// A verification key of a fixed byte length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifyingKey<const N: usize>([u8; N]);

impl<const N: usize> VerifyingKey<N> {
    /// Wraps an exact-length verification key.
    #[must_use]
    pub const fn from_array(bytes: [u8; N]) -> Self {
        Self(bytes)
    }

    /// Borrows the raw key bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; N] {
        &self.0
    }
}

impl<const N: usize> TryFrom<&[u8]> for VerifyingKey<N> {
    type Error = PqError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        let Ok(array) = <[u8; N]>::try_from(bytes) else {
            return Err(PqError::InvalidLength);
        };
        Ok(Self::from_array(array))
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::*;

    #[test]
    fn signing_key_debug_is_redacted() {
        let key = SigningKey::<32>::from_array([0xa5_u8; 32]);
        let rendered = format!("{key:?}");
        assert!(rendered.contains("REDACTED"), "redacted");
        assert!(!rendered.contains("a5"), "no raw bytes");
    }

    #[test]
    fn typed_keys_enforce_length() {
        assert!(SigningKey::<32>::try_from(&[1_u8; 31][..]).is_err(), "short key");
        assert!(VerifyingKey::<32>::try_from(&[1_u8; 33][..]).is_err(), "long key");
        let key = SigningKey::<32>::try_from(&[2_u8; 32][..]).expect("exact");
        assert_eq!(key.as_bytes(), &[2_u8; 32], "bytes preserved");
    }
}
