//! Local signer/verifier adapter with ecosystem-compatible method shapes.
//!
//! No external crate is used: these traits mirror the common `try_sign` and
//! `verify` shapes so consumers can wrap native keys without a dependency.

use crate::error::PqError;
use crate::slh_dsa::SlhDsaSha2_128f;

/// Deterministic signer over a fixed signature size.
pub trait TrySign<const N: usize> {
    /// Signs `message` into a fixed-size array.
    ///
    /// # Errors
    ///
    /// Returns [`PqError`] when a buffer is malformed.
    fn try_sign(&self, message: &[u8]) -> Result<[u8; N], PqError>;
}

/// Verifier over a fixed signature size.
pub trait Verify<const N: usize> {
    /// Verifies `signature` over `message`.
    ///
    /// # Errors
    ///
    /// Returns [`PqError`] when a buffer is malformed or the signature is bad.
    fn verify(&self, message: &[u8], signature: &[u8; N]) -> Result<(), PqError>;
}

/// Adapter for an owned SLH-DSA SHA2-128f signing key.
#[expect(missing_copy_implementations, reason = "secret key must not be silently duplicated")]
pub struct SlhSigner {
    secret: [u8; 64],
}

impl core::fmt::Debug for SlhSigner {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("SlhSigner([REDACTED])")
    }
}

impl SlhSigner {
    /// Wraps an exact-length signing key.
    #[must_use]
    pub const fn new(secret: [u8; 64]) -> Self {
        Self { secret }
    }
}

impl TrySign<17088> for SlhSigner {
    #[expect(clippy::large_stack_arrays, reason = "fixed SLH-DSA signature buffer")]
    fn try_sign(&self, message: &[u8]) -> Result<[u8; 17088], PqError> {
        let mut out = [0_u8; 17088];
        SlhDsaSha2_128f::sign_deterministic(&self.secret, message, &mut out)?;
        Ok(out)
    }
}

/// Adapter for an owned SLH-DSA SHA2-128f verification key.
#[derive(Debug, Clone, Copy)]
pub struct SlhVerifier {
    public: [u8; 32],
}

impl SlhVerifier {
    /// Wraps an exact-length verification key.
    #[must_use]
    pub const fn new(public: [u8; 32]) -> Self {
        Self { public }
    }
}

impl Verify<17088> for SlhVerifier {
    fn verify(&self, message: &[u8], signature: &[u8; 17088]) -> Result<(), PqError> {
        SlhDsaSha2_128f::verify_signature(&self.public, message, signature)
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::*;
    use crate::fake::CounterEntropy;
    use crate::traits::PqSignature;

    #[test]
    fn signer_debug_is_redacted() {
        let signer = SlhSigner::new([0xa5_u8; 64]);
        let rendered = format!("{signer:?}");
        assert!(rendered.contains("REDACTED"), "redacted");
        assert!(!rendered.contains("a5"), "no raw bytes");
    }

    #[test]
    fn adapter_roundtrip() {
        let mut entropy = CounterEntropy::new(19);
        let mut secret = [0_u8; 64];
        let mut public = [0_u8; 32];
        SlhDsaSha2_128f::generate(&mut entropy, &mut secret, &mut public).expect("keygen");
        let signer = SlhSigner::new(secret);
        let signature = signer.try_sign(b"adapter").expect("sign");
        let verifier = SlhVerifier::new(public);
        verifier.verify(b"adapter", &signature).expect("verify");
    }
}
