//! ML-DSA-65 digital signatures (FIPS 204) through the sovereign plug.
//!
//! The type is stateless: keys and signatures are fixed-size byte arrays and
//! every operation is deterministic once its entropy is fixed. Signing uses
//! the FIPS 204 deterministic variant, so the trait needs no randomness at
//! signature time; hedged signing is available explicitly with a caller seed.

use crate::dsa_core::{
    external_digest, keygen, sign_external, sign_internal, verify_external, verify_internal,
};
use crate::dsa_encode::{PK_LEN, SIG_LEN, SK_LEN};
use crate::error::PqError;
use crate::traits::{EntropySource, PqSignature};

/// Module-lattice signature scheme at FIPS 204 security category 3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct MlDsa65;

impl MlDsa65 {
    /// Length of a verification key in bytes.
    pub const PUBLIC_KEY_LEN: usize = PK_LEN;
    /// Length of a signing key in bytes.
    pub const SECRET_KEY_LEN: usize = SK_LEN;
    /// Length of a signature in bytes.
    pub const SIGNATURE_LEN: usize = SIG_LEN;

    /// Derives a key pair directly from a 32-byte seed.
    ///
    /// # Errors
    ///
    /// Returns [`PqError::InvalidLength`] when a buffer has the wrong length.
    pub fn generate_from_seed(
        seed: &[u8; 32],
        secret_key_out: &mut [u8],
        public_key_out: &mut [u8],
    ) -> Result<(), PqError> {
        if secret_key_out.len() != SK_LEN || public_key_out.len() != PK_LEN {
            return Err(PqError::InvalidLength);
        }
        let (public, secret) = keygen(seed);
        public_key_out.copy_from_slice(&public);
        secret_key_out.copy_from_slice(&secret);
        Ok(())
    }

    /// Signs with the FIPS 204 *internal* interface (no context prefix).
    ///
    /// Known-answer tests use this entry point; interoperable callers must
    /// use [`MlDsa65::sign_with_context`] instead.
    ///
    /// # Errors
    ///
    /// Returns [`PqError::InvalidLength`] on a length mismatch, or
    /// [`PqError::RandomnessExhausted`] if no acceptable response is found.
    pub fn sign_deterministic(
        secret_key: &[u8],
        message: &[u8],
        signature_out: &mut [u8],
    ) -> Result<(), PqError> {
        Self::sign_hedged(secret_key, message, &[0_u8; 32], signature_out)
    }

    /// Signs with an explicit 32-byte hedging seed.
    ///
    /// # Errors
    ///
    /// Returns [`PqError::InvalidLength`] on a length mismatch, or
    /// [`PqError::RandomnessExhausted`] if no acceptable response is found.
    pub fn sign_hedged(
        secret_key: &[u8],
        message: &[u8],
        randomness: &[u8; 32],
        signature_out: &mut [u8],
    ) -> Result<(), PqError> {
        let Ok(secret) = <&[u8; SK_LEN]>::try_from(secret_key) else {
            return Err(PqError::InvalidLength);
        };
        if signature_out.len() != SIG_LEN {
            return Err(PqError::InvalidLength);
        }
        let signature = sign_internal(secret, message, randomness).ok_or(PqError::RandomnessExhausted)?;
        signature_out.copy_from_slice(&signature);
        Ok(())
    }

    /// Verifies a signature, failing closed on any malformed input.
    ///
    /// # Errors
    ///
    /// Returns [`PqError::InvalidLength`] on a length mismatch, or
    /// [`PqError::InvalidSignature`] when verification fails.
    pub fn verify_signature(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), PqError> {
        let Ok(public) = <&[u8; PK_LEN]>::try_from(public_key) else {
            return Err(PqError::InvalidLength);
        };
        let Ok(signed) = <&[u8; SIG_LEN]>::try_from(signature) else {
            return Err(PqError::InvalidLength);
        };
        if verify_internal(public, message, signed) {
            Ok(())
        } else {
            Err(PqError::InvalidSignature)
        }
    }
}

impl PqSignature for MlDsa65 {
    const PUBLIC_KEY_LEN: usize = PK_LEN;
    const SECRET_KEY_LEN: usize = SK_LEN;
    const SIGNATURE_LEN: usize = SIG_LEN;

    fn generate(
        entropy: &mut dyn EntropySource,
        secret_key_out: &mut [u8],
        public_key_out: &mut [u8],
    ) -> Result<(), PqError> {
        if secret_key_out.len() != SK_LEN || public_key_out.len() != PK_LEN {
            return Err(PqError::InvalidLength);
        }
        let mut seed = [0_u8; 32];
        entropy.fill_bytes(&mut seed)?;
        Self::generate_from_seed(&seed, secret_key_out, public_key_out)
    }

    fn sign(
        secret_key: &[u8],
        message: &[u8],
        signature_out: &mut [u8],
    ) -> Result<(), PqError> {
        Self::sign_with_context(secret_key, &[], message, signature_out)
    }

    fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), PqError> {
        Self::verify_with_context(public_key, &[], message, signature)
    }
}

impl MlDsa65 {
    /// Signs with a context string using the FIPS 204 external interface.
    ///
    /// The formatted message is `0x00 || len(ctx) || ctx || M`; an empty
    /// context therefore still contributes two prefix bytes.
    ///
    /// # Errors
    ///
    /// Returns [`PqError::InvalidLength`] on a length mismatch or a context
    /// longer than 255 bytes, or [`PqError::RandomnessExhausted`] on rejection.
    pub fn sign_with_context(
        secret_key: &[u8],
        context: &[u8],
        message: &[u8],
        signature_out: &mut [u8],
    ) -> Result<(), PqError> {
        let Ok(secret) = <&[u8; SK_LEN]>::try_from(secret_key) else {
            return Err(PqError::InvalidLength);
        };
        if signature_out.len() != SIG_LEN || context.len() > 255 {
            return Err(PqError::InvalidLength);
        }
        let signature = sign_external(secret, context, message, &[0_u8; 32])
            .ok_or(PqError::RandomnessExhausted)?;
        signature_out.copy_from_slice(&signature);
        Ok(())
    }

    /// Verifies with a context string using the FIPS 204 external interface.
    ///
    /// # Errors
    ///
    /// Returns [`PqError::InvalidLength`] on a length mismatch or a context
    /// longer than 255 bytes, or [`PqError::InvalidSignature`] on rejection.
    pub fn verify_with_context(
        public_key: &[u8],
        context: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), PqError> {
        let Ok(public) = <&[u8; PK_LEN]>::try_from(public_key) else {
            return Err(PqError::InvalidLength);
        };
        let Ok(signed) = <&[u8; SIG_LEN]>::try_from(signature) else {
            return Err(PqError::InvalidLength);
        };
        if context.len() > 255 {
            return Err(PqError::InvalidLength);
        }
        if verify_external(public, context, message, signed) {
            Ok(())
        } else {
            Err(PqError::InvalidSignature)
        }
    }

    /// Exposes the formatted message representative for deterministic tests.
    #[must_use]
    pub fn external_message(key_hash: &[u8; 64], context: &[u8], message: &[u8]) -> Option<[u8; 64]> {
        external_digest(key_hash, context, message)
    }
}

#[cfg(test)]
mod tests {
    use super::MlDsa65;
    use crate::error::PqError;
    use crate::fake::CounterEntropy;
    use crate::traits::PqSignature;

    #[test]
    fn plug_generates_signs_and_verifies() {
        let mut entropy = CounterEntropy::new(1);
        let mut secret = [0_u8; MlDsa65::SECRET_KEY_LEN];
        let mut public = [0_u8; MlDsa65::PUBLIC_KEY_LEN];
        MlDsa65::generate(&mut entropy, &mut secret, &mut public).expect("keygen");
        let mut signature = [0_u8; MlDsa65::SIGNATURE_LEN];
        MlDsa65::sign(&secret, b"plug", &mut signature).expect("sign");
        MlDsa65::verify(&public, b"plug", &signature).expect("verify");
        assert_eq!(MlDsa65::verify(&public, b"other", &signature), Err(PqError::InvalidSignature), "message bound");
    }

    #[test]
    fn external_context_is_bound() {
        let mut entropy = CounterEntropy::new(11);
        let mut secret = [0_u8; MlDsa65::SECRET_KEY_LEN];
        let mut public = [0_u8; MlDsa65::PUBLIC_KEY_LEN];
        MlDsa65::generate(&mut entropy, &mut secret, &mut public).expect("keygen");
        let mut signature = [0_u8; MlDsa65::SIGNATURE_LEN];
        MlDsa65::sign_with_context(&secret, b"ctx", b"message", &mut signature).expect("sign");
        MlDsa65::verify_with_context(&public, b"ctx", b"message", &signature).expect("verify");
        assert_eq!(
            MlDsa65::verify_with_context(&public, b"other", b"message", &signature),
            Err(PqError::InvalidSignature),
            "context bound"
        );
        assert_eq!(
            MlDsa65::sign_with_context(&secret, &[0_u8; 256], b"m", &mut signature),
            Err(PqError::InvalidLength),
            "context length"
        );
    }

    #[test]
    fn length_and_hedge_errors_fail_closed() {
        assert_eq!(MlDsa65::verify(&[], b"x", &[]), Err(PqError::InvalidLength), "short key");
        assert_eq!(MlDsa65::sign_deterministic(&[], b"x", &mut [0_u8; 3309]), Err(PqError::InvalidLength), "short secret");
        assert_eq!(MlDsa65::sign_hedged(&[0_u8; 4032], b"x", &[0_u8; 32], &mut []), Err(PqError::InvalidLength), "short signature");
    }
}
