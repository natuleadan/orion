//! Public ML-DSA-44 and ML-DSA-87 entry points through the sovereign plug.

use crate::error::PqError;
use crate::ml_dsa_engine as engine;
use crate::ml_dsa_levels::{ML_DSA_44, ML_DSA_87};
use crate::traits::{EntropySource, PqSignature};

macro_rules! implement_ml_dsa_level {
    ($name:ident, $params:expr, $doc:expr) => {
        #[doc = $doc]
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
        #[non_exhaustive]
        pub struct $name;

        impl $name {
            /// Verification key length in bytes.
            pub const PUBLIC_KEY_LEN: usize = $params.pk_len();
            /// Signing key length in bytes.
            pub const SECRET_KEY_LEN: usize = $params.sk_len();
            /// Signature length in bytes.
            pub const SIGNATURE_LEN: usize = $params.sig_len();

            /// Derives a key pair from a 32-byte seed.
            ///
            /// # Errors
            ///
            /// Returns [`PqError::InvalidLength`] on a buffer mismatch.
            pub fn generate_from_seed(
                seed: &[u8; 32],
                secret_key_out: &mut [u8],
                public_key_out: &mut [u8],
            ) -> Result<(), PqError> {
                if secret_key_out.len() != Self::SECRET_KEY_LEN
                    || public_key_out.len() != Self::PUBLIC_KEY_LEN
                {
                    return Err(PqError::InvalidLength);
                }
                let (public, secret) = engine::keygen($params, seed);
                public_key_out.copy_from_slice(&public[..Self::PUBLIC_KEY_LEN]);
                secret_key_out.copy_from_slice(&secret[..Self::SECRET_KEY_LEN]);
                Ok(())
            }

            /// Signs with the FIPS 204 external interface and a context.
            ///
            /// # Errors
            ///
            /// Returns [`PqError::InvalidLength`] on a mismatch or
            /// [`PqError::RandomnessExhausted`] on repeated rejection.
            pub fn sign_with_context(
                secret_key: &[u8],
                context: &[u8],
                message: &[u8],
                signature_out: &mut [u8],
            ) -> Result<(), PqError> {
                if secret_key.len() != Self::SECRET_KEY_LEN
                    || signature_out.len() != Self::SIGNATURE_LEN
                    || context.len() > 255
                {
                    return Err(PqError::InvalidLength);
                }
                let signature = engine::sign($params, secret_key, message, Some(context))
                    .ok_or(PqError::RandomnessExhausted)?;
                signature_out.copy_from_slice(&signature[..Self::SIGNATURE_LEN]);
                Ok(())
            }

            /// Signs through the FIPS 204 internal interface with a hedging seed.
            ///
            /// # Errors
            ///
            /// Returns [`PqError::InvalidLength`] on a mismatch or
            /// [`PqError::RandomnessExhausted`] on repeated rejection.
            pub fn sign_hedged(
                secret_key: &[u8],
                message: &[u8],
                randomness: &[u8; 32],
                signature_out: &mut [u8],
            ) -> Result<(), PqError> {
                if secret_key.len() != Self::SECRET_KEY_LEN
                    || signature_out.len() != Self::SIGNATURE_LEN
                {
                    return Err(PqError::InvalidLength);
                }
                let signature = engine::sign_with_rnd($params, secret_key, message, None, randomness)
                    .ok_or(PqError::RandomnessExhausted)?;
                signature_out.copy_from_slice(&signature[..Self::SIGNATURE_LEN]);
                Ok(())
            }

            /// Verifies with the FIPS 204 external interface and a context.
            ///
            /// # Errors
            ///
            /// Returns [`PqError::InvalidLength`] on a mismatch or
            /// [`PqError::InvalidSignature`] on rejection.
            pub fn verify_with_context(
                public_key: &[u8],
                context: &[u8],
                message: &[u8],
                signature: &[u8],
            ) -> Result<(), PqError> {
                if public_key.len() != Self::PUBLIC_KEY_LEN
                    || signature.len() != Self::SIGNATURE_LEN
                    || context.len() > 255
                {
                    return Err(PqError::InvalidLength);
                }
                if engine::verify($params, public_key, message, Some(context), signature) {
                    Ok(())
                } else {
                    Err(PqError::InvalidSignature)
                }
            }

            /// Signs through the FIPS 204 internal interface (for KATs).
            ///
            /// # Errors
            ///
            /// Returns [`PqError::InvalidLength`] on a mismatch or
            /// [`PqError::RandomnessExhausted`] on repeated rejection.
            pub fn sign_internal_kat(
                secret_key: &[u8],
                message: &[u8],
                signature_out: &mut [u8],
            ) -> Result<(), PqError> {
                if secret_key.len() != Self::SECRET_KEY_LEN
                    || signature_out.len() != Self::SIGNATURE_LEN
                {
                    return Err(PqError::InvalidLength);
                }
                let signature = engine::sign($params, secret_key, message, None)
                    .ok_or(PqError::RandomnessExhausted)?;
                signature_out.copy_from_slice(&signature[..Self::SIGNATURE_LEN]);
                Ok(())
            }

            /// Verifies through the FIPS 204 internal interface (for KATs).
            ///
            /// # Errors
            ///
            /// Returns [`PqError::InvalidLength`] on a mismatch or
            /// [`PqError::InvalidSignature`] on rejection.
            pub fn verify_internal_kat(
                public_key: &[u8],
                message: &[u8],
                signature: &[u8],
            ) -> Result<(), PqError> {
                if public_key.len() != Self::PUBLIC_KEY_LEN
                    || signature.len() != Self::SIGNATURE_LEN
                {
                    return Err(PqError::InvalidLength);
                }
                if engine::verify($params, public_key, message, None, signature) {
                    Ok(())
                } else {
                    Err(PqError::InvalidSignature)
                }
            }
        }

        impl PqSignature for $name {
            const PUBLIC_KEY_LEN: usize = $params.pk_len();
            const SECRET_KEY_LEN: usize = $params.sk_len();
            const SIGNATURE_LEN: usize = $params.sig_len();

            fn generate(
                entropy: &mut dyn EntropySource,
                secret_key_out: &mut [u8],
                public_key_out: &mut [u8],
            ) -> Result<(), PqError> {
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
    };
}

implement_ml_dsa_level!(
    MlDsa44,
    ML_DSA_44,
    "Module-lattice signature scheme at FIPS 204 security category 2."
);
implement_ml_dsa_level!(
    MlDsa87,
    ML_DSA_87,
    "Module-lattice signature scheme at FIPS 204 security category 5."
);

#[cfg(test)]
mod tests {
    use super::{MlDsa44, MlDsa87};
    use crate::fake::CounterEntropy;
    use crate::traits::PqSignature;
    use crate::PqError;

    fn roundtrip<S: PqSignature>(seed: u64) {
        let mut entropy = CounterEntropy::new(seed);
        let mut secret = [0_u8; crate::dsa_generic::MAX_SK];
        let mut public = [0_u8; crate::dsa_generic::MAX_PK];
        S::generate(&mut entropy, &mut secret[..S::SECRET_KEY_LEN], &mut public[..S::PUBLIC_KEY_LEN])
            .expect("keygen");
        let mut signature = [0_u8; crate::dsa_generic::MAX_SIG];
        S::sign(&secret[..S::SECRET_KEY_LEN], b"level message", &mut signature[..S::SIGNATURE_LEN])
            .expect("sign");
        S::verify(&public[..S::PUBLIC_KEY_LEN], b"level message", &signature[..S::SIGNATURE_LEN])
            .expect("verify");
        assert_eq!(
            S::verify(&public[..S::PUBLIC_KEY_LEN], b"other", &signature[..S::SIGNATURE_LEN]),
            Err(PqError::InvalidSignature),
            "message bound"
        );
    }

    #[test]
    fn both_extra_levels_round_trip() {
        roundtrip::<MlDsa44>(3);
        roundtrip::<MlDsa87>(5);
    }
}
