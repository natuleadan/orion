//! Public SLH-DSA parameter sets through the sovereign signature plug.

use crate::error::PqError;
use crate::slh_engine;
use crate::slh_params::{
    SHA2_128F, SHA2_128S, SHA2_192F, SHA2_192S, SHA2_256F, SHA2_256S, SHAKE_128F, SHAKE_128S,
    SHAKE_192F, SHAKE_192S, SHAKE_256F, SHAKE_256S,
};
use crate::traits::{EntropySource, PqSignature};
use crate::zeroize::Zeroing;

/// Maximum message size accepted by the SLH-DSA wrappers.
pub const MAX_MESSAGE: usize = 4096;
/// Maximum signature buffer across all parameter sets.
pub const MAX_SIGNATURE: usize = 49_856;
/// Maximum key buffer across all parameter sets.
pub const MAX_KEY: usize = 128;

macro_rules! implement_slh {
    ($name:ident, $params:expr, $doc:expr) => {
        #[doc = $doc]
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
        #[non_exhaustive]
        pub struct $name;

        impl $name {
            /// Verification key length in bytes.
            pub const PUBLIC_KEY_LEN: usize = $params.pk_bytes();
            /// Signing key length in bytes.
            pub const SECRET_KEY_LEN: usize = $params.sk_bytes();
            /// Signature length in bytes.
            pub const SIGNATURE_LEN: usize = $params.sig_bytes();

            /// Derives a key pair from three `n`-byte seeds.
            ///
            /// # Errors
            ///
            /// Returns [`PqError::InvalidLength`] when a buffer is too short.
            pub fn generate_from_seeds(
                sk_seed: &[u8],
                sk_prf: &[u8],
                pk_seed: &[u8],
                secret_out: &mut [u8],
                public_out: &mut [u8],
            ) -> Result<(), PqError> {
                if sk_seed.len() < $params.n
                    || sk_prf.len() < $params.n
                    || pk_seed.len() < $params.n
                    || secret_out.len() < Self::SECRET_KEY_LEN
                    || public_out.len() < Self::PUBLIC_KEY_LEN
                {
                    return Err(PqError::InvalidLength);
                }
                let (public, secret) = slh_engine::keygen(
                    $params,
                    &sk_seed[..$params.n],
                    &sk_prf[..$params.n],
                    &pk_seed[..$params.n],
                );
                public_out[..Self::PUBLIC_KEY_LEN].copy_from_slice(&public[..Self::PUBLIC_KEY_LEN]);
                secret_out[..Self::SECRET_KEY_LEN].copy_from_slice(&secret[..Self::SECRET_KEY_LEN]);
                Ok(())
            }

            /// Signs deterministically (FIPS 205 `opt_rand = PK.seed`).
            ///
            /// # Errors
            ///
            /// Returns [`PqError::InvalidLength`] on a key, buffer or message
            /// mismatch (messages over [`MAX_MESSAGE`] are rejected).
            pub fn sign_deterministic(
                secret: &[u8],
                message: &[u8],
                signature_out: &mut [u8],
            ) -> Result<(), PqError> {
                if secret.len() < Self::SECRET_KEY_LEN
                    || signature_out.len() < Self::SIGNATURE_LEN
                    || message.len() > MAX_MESSAGE
                {
                    return Err(PqError::InvalidLength);
                }
                slh_engine::sign($params, &secret[..Self::SECRET_KEY_LEN], message, &mut signature_out[..Self::SIGNATURE_LEN]);
                Ok(())
            }

            /// Verifies a signature, failing closed on malformed inputs.
            ///
            /// # Errors
            ///
            /// Returns [`PqError::InvalidLength`] on a length or message mismatch
            /// (messages over [`MAX_MESSAGE`] are rejected) or
            /// [`PqError::InvalidSignature`] on rejection.
            pub fn verify_signature(
                public: &[u8],
                message: &[u8],
                signature: &[u8],
            ) -> Result<(), PqError> {
                if public.len() != Self::PUBLIC_KEY_LEN
                    || signature.len() != Self::SIGNATURE_LEN
                    || message.len() > MAX_MESSAGE
                {
                    return Err(PqError::InvalidLength);
                }
                if slh_engine::verify($params, public, message, signature) {
                    Ok(())
                } else {
                    Err(PqError::InvalidSignature)
                }
            }
        }

        impl PqSignature for $name {
            const PUBLIC_KEY_LEN: usize = $params.pk_bytes();
            const SECRET_KEY_LEN: usize = $params.sk_bytes();
            const SIGNATURE_LEN: usize = $params.sig_bytes();

            fn generate(
                entropy: &mut dyn EntropySource,
                secret_out: &mut [u8],
                public_out: &mut [u8],
            ) -> Result<(), PqError> {
                let mut sk_seed = Zeroing([0_u8; 32]);
                let mut sk_prf = Zeroing([0_u8; 32]);
                let mut pk_seed = Zeroing([0_u8; 32]);
                for seed in [&mut sk_seed, &mut sk_prf, &mut pk_seed] {
                    entropy.fill_bytes(&mut seed[..])?;
                }
                Self::generate_from_seeds(
                    &sk_seed[..$params.n],
                    &sk_prf[..$params.n],
                    &pk_seed[..$params.n],
                    secret_out,
                    public_out,
                )
            }

            fn sign(secret: &[u8], message: &[u8], signature_out: &mut [u8]) -> Result<(), PqError> {
                Self::sign_deterministic(secret, message, signature_out)
            }

            fn verify(public: &[u8], message: &[u8], signature: &[u8]) -> Result<(), PqError> {
                Self::verify_signature(public, message, signature)
            }
        }
    };
}

implement_slh!(SlhDsaSha2_128s, SHA2_128S, "SLH-DSA-SHA2-128s (FIPS 205).");
implement_slh!(SlhDsaSha2_128f, SHA2_128F, "SLH-DSA-SHA2-128f (FIPS 205).");
implement_slh!(SlhDsaSha2_192s, SHA2_192S, "SLH-DSA-SHA2-192s (FIPS 205).");
implement_slh!(SlhDsaSha2_192f, SHA2_192F, "SLH-DSA-SHA2-192f (FIPS 205).");
implement_slh!(SlhDsaSha2_256s, SHA2_256S, "SLH-DSA-SHA2-256s (FIPS 205).");
implement_slh!(SlhDsaSha2_256f, SHA2_256F, "SLH-DSA-SHA2-256f (FIPS 205).");
implement_slh!(SlhDsaShake128s, SHAKE_128S, "SLH-DSA-SHAKE-128s (FIPS 205).");
implement_slh!(SlhDsaShake128f, SHAKE_128F, "SLH-DSA-SHAKE-128f (FIPS 205).");
implement_slh!(SlhDsaShake192s, SHAKE_192S, "SLH-DSA-SHAKE-192s (FIPS 205).");
implement_slh!(SlhDsaShake192f, SHAKE_192F, "SLH-DSA-SHAKE-192f (FIPS 205).");
implement_slh!(SlhDsaShake256s, SHAKE_256S, "SLH-DSA-SHAKE-256s (FIPS 205).");
implement_slh!(SlhDsaShake256f, SHAKE_256F, "SLH-DSA-SHAKE-256f (FIPS 205).");

#[cfg(test)]
mod tests {
    use super::SlhDsaSha2_128f;
    use crate::PqError;
    use crate::fake::CounterEntropy;
    use crate::traits::PqSignature;

    #[test]
    fn all_twelve_sets_round_trip() {
        roundtrip::<super::SlhDsaSha2_128s>(1);
        roundtrip::<super::SlhDsaSha2_128f>(2);
        roundtrip::<super::SlhDsaSha2_192s>(3);
        roundtrip::<super::SlhDsaSha2_192f>(4);
        roundtrip::<super::SlhDsaSha2_256s>(5);
        roundtrip::<super::SlhDsaSha2_256f>(6);
        roundtrip::<super::SlhDsaShake128s>(7);
        roundtrip::<super::SlhDsaShake128f>(8);
        roundtrip::<super::SlhDsaShake192s>(9);
        roundtrip::<super::SlhDsaShake192f>(10);
        roundtrip::<super::SlhDsaShake256s>(11);
        roundtrip::<super::SlhDsaShake256f>(12);
    }

    #[expect(clippy::large_stack_arrays, reason = "fixed maximum signature buffer in a test")]
    fn roundtrip<S: PqSignature>(seed: u64) {
        let mut entropy = CounterEntropy::new(seed);
        let mut secret = [0_u8; super::MAX_KEY];
        let mut public = [0_u8; super::MAX_KEY];
        S::generate(
            &mut entropy,
            &mut secret[..S::SECRET_KEY_LEN],
            &mut public[..S::PUBLIC_KEY_LEN],
        )
        .expect("keygen");
        let mut signature = [0_u8; super::MAX_SIGNATURE];
        S::sign(
            &secret[..S::SECRET_KEY_LEN],
            b"all sets",
            &mut signature[..S::SIGNATURE_LEN],
        )
        .expect("sign");
        S::verify(
            &public[..S::PUBLIC_KEY_LEN],
            b"all sets",
            &signature[..S::SIGNATURE_LEN],
        )
        .expect("verify");
    }

    #[test]
    #[expect(clippy::large_stack_arrays, reason = "fixed maximum signature buffer in a test")]
    fn message_bound_is_enforced() {
        let message = [0x5a_u8; super::MAX_MESSAGE];
        let mut secret = [0_u8; 64];
        let mut public = [0_u8; 32];
        let mut entropy = CounterEntropy::new(21);
        super::SlhDsaSha2_128f::generate(&mut entropy, &mut secret, &mut public).expect("keygen");
        let mut signature = [0_u8; super::MAX_SIGNATURE];
        super::SlhDsaSha2_128f::sign(&secret, &message, &mut signature[..17088]).expect("4096 bytes");
        super::SlhDsaSha2_128f::verify(&public, &message, &signature[..17088]).expect("verify");
        let too_long = [0x5a_u8; super::MAX_MESSAGE + 1];
        assert_eq!(
            super::SlhDsaSha2_128f::sign(&secret, &too_long, &mut signature[..17088]),
            Err(PqError::InvalidLength),
            "sign bound"
        );
        assert_eq!(
            super::SlhDsaSha2_128f::verify(&public, &too_long, &signature[..17088]),
            Err(PqError::InvalidLength),
            "verify bound"
        );
    }

    #[test]
    #[expect(clippy::large_stack_arrays, reason = "fixed maximum buffers in a test")]
    fn shake_256f_accepts_max_message() {
        let message = [0xa5_u8; super::MAX_MESSAGE];
        let mut secret = [0_u8; 128];
        let mut public = [0_u8; 64];
        let mut entropy = CounterEntropy::new(22);
        super::SlhDsaShake256f::generate(&mut entropy, &mut secret, &mut public).expect("keygen");
        let mut signature = [0_u8; super::MAX_SIGNATURE];
        super::SlhDsaShake256f::sign(&secret, &message, &mut signature).expect("4096 bytes");
        super::SlhDsaShake256f::verify(&public, &message, &signature).expect("verify");
    }

    #[test]
    #[expect(clippy::large_stack_arrays, reason = "fixed maximum signature buffer in a test")]
    fn sha2_128f_roundtrip() {
        let mut entropy = CounterEntropy::new(13);
        let mut secret = [0_u8; 64];
        let mut public = [0_u8; 32];
        SlhDsaSha2_128f::generate(&mut entropy, &mut secret, &mut public).expect("keygen");
        let mut signature = [0_u8; SlhDsaSha2_128f::SIGNATURE_LEN];
        SlhDsaSha2_128f::sign(&secret, b"hash-based message", &mut signature).expect("sign");
        SlhDsaSha2_128f::verify(&public, b"hash-based message", &signature).expect("verify");
        assert_eq!(
            SlhDsaSha2_128f::verify(&public, b"other", &signature),
            Err(PqError::InvalidSignature),
            "message bound"
        );
    }
}
