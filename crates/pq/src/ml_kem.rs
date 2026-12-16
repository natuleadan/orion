//! ML-KEM key encapsulation (FIPS 203, sections 7.2-8).
//!
//! [`MlKem768`], [`MlKem512`], and [`MlKem1024`] implement key generation,
//! encapsulation, and decapsulation with implicit rejection over the
//! [`crate::traits`] plug. Long-lived secrets live in zeroizing buffers;
//! temporary decapsulation buffers are cleared on drop by the shared guard.
//! Every level validates `ek` coefficients (section 7.2) and `H(ek)` in `dk`
//! (section 7.3) before use; typed keys and raw slices share those checks.
//! The K-PKE layer underneath lives in the private `k_pke` module.
//!
//! # Examples
//!
//! ```
//! use orion_pq::ml_kem::{DecapsulationKey, EncapsulationKey, MlKem768};
//! use orion_pq::traits::EntropySource;
//! use orion_pq::PqError;
//!
//! struct Fixed;
//! impl EntropySource for Fixed {
//!     fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), PqError> {
//!         for (index, slot) in out.iter_mut().enumerate() {
//!             *slot = index as u8;
//!         }
//!         Ok(())
//!     }
//! }
//!
//! let mut entropy = Fixed;
//! let pair = MlKem768::generate_keypair(&mut entropy).expect("fixed entropy");
//! assert_eq!(pair.encapsulation.as_slice().len(), 1184, "ek length");
//! ```

use crate::kem::{
    MlKem512 as MlKem512Params, MlKem768 as MlKem768Params,
    MlKem1024 as MlKem1024Params, MlKemParams,
};
pub use crate::kem::{MlKem1024, MlKem512};
use crate::ml_kem_core::{decaps_bytes, encaps_bytes, keygen_bytes};
use crate::ntt::Q;
use crate::shake::sha3_256;
use crate::traits::{EntropySource, PqKem};
use crate::PqError;
use orion_crypto::SecretBytes;

/// Encapsulation key length in bytes (ML-KEM-768).
pub const ENCAPSULATION_KEY_LEN: usize = 1184;
/// Decapsulation key length in bytes (ML-KEM-768).
pub const DECAPSULATION_KEY_LEN: usize = 2400;
/// Ciphertext length in bytes (ML-KEM-768).
pub const CIPHERTEXT_LEN: usize = 1088;
/// Shared secret length in bytes.
pub const SHARED_SECRET_LEN: usize = 32;

/// Validates the 12-bit coefficients of an `ek` encoding (FIPS 203 §7.2).
fn check_encapsulation_key<P: MlKemParams>(ek: &[u8]) -> Result<(), PqError> {
    if ek.len() != P::ENCAPSULATION_KEY_LEN {
        return Err(PqError::InvalidLength);
    }
    let bound = Q.unsigned_abs();
    let reduced = ek[..P::PUBLIC_PREFIX].as_chunks::<3>().0.iter().all(|chunk| {
        let first = u16::from(chunk[0]) | ((u16::from(chunk[1]) & 0x0f) << 8);
        let second = (u16::from(chunk[1]) >> 4) | (u16::from(chunk[2]) << 4);
        first < bound && second < bound
    });
    if reduced {
        Ok(())
    } else {
        Err(PqError::InvalidEncoding)
    }
}

/// Validates the embedded `H(ek)` of a `dk` encoding (FIPS 203 §7.3).
fn check_decapsulation_key<P: MlKemParams>(dk: &[u8]) -> Result<(), PqError> {
    if dk.len() != P::DECAPSULATION_KEY_LEN {
        return Err(PqError::InvalidLength);
    }
    let prefix = P::SECRET_PREFIX;
    let at = prefix + P::ENCAPSULATION_KEY_LEN;
    let expected = sha3_256(&dk[prefix..at]);
    let mut diff = 0_u8;
    for (left, right) in expected.iter().zip(dk[at..at + 32].iter()) {
        diff |= left ^ right;
    }
    if diff == 0 {
        Ok(())
    } else {
        Err(PqError::InvalidEncoding)
    }
}

/// Defines validated key types for one ML-KEM level.
macro_rules! define_key_types {
    ($level:ident, $params:ident, $ek:ident, $dk:ident, $ek_len:expr, $dk_len:expr) => {
        #[doc = concat!("Validated encapsulation key for [`", stringify!($level), "`] (FIPS 203 §7.2).")]
        #[derive(Debug, Clone)]
        pub struct $ek([u8; $ek_len]);

        impl $ek {
            /// Borrows the raw encoding.
            #[must_use]
            pub const fn as_slice(&self) -> &[u8; $ek_len] {
                &self.0
            }

            /// Parses an `ek`, rejecting unreduced 12-bit coefficients.
            ///
            /// # Errors
            ///
            /// Returns [`PqError::InvalidLength`] on a wrong length or
            /// [`PqError::InvalidEncoding`] when a coefficient exceeds `q`.
            pub fn from_slice(slice: &[u8]) -> Result<Self, PqError> {
                check_encapsulation_key::<$params>(slice)?;
                let mut bytes = [0_u8; $ek_len];
                bytes.copy_from_slice(slice);
                Ok(Self(bytes))
            }
        }

        #[doc = concat!("Validated decapsulation key for [`", stringify!($level), "`] (FIPS 203 §7.3).")]
        #[derive(Debug)]
        pub struct $dk {
            /// Raw `dk` bytes (`s_hat || ek || H(ek) || z`), erased on drop.
            bytes: SecretBytes<$dk_len>,
        }

        impl $dk {
            /// Parses a `dk`, checking its embedded `H(ek)` in constant time.
            ///
            /// # Errors
            ///
            /// Returns [`PqError::InvalidLength`] on a wrong length or
            /// [`PqError::InvalidEncoding`] when `H(ek)` does not match.
            pub fn try_from_slice(slice: &[u8]) -> Result<Self, PqError> {
                check_decapsulation_key::<$params>(slice)?;
                let mut bytes = [0_u8; $dk_len];
                bytes.copy_from_slice(slice);
                Ok(Self { bytes: SecretBytes::new(bytes) })
            }

            /// Copies the raw encoding out (handle with care).
            #[must_use]
            pub fn as_slice(&self) -> [u8; $dk_len] {
                let mut out = [0_u8; $dk_len];
                self.bytes.copy_into(&mut out);
                out
            }

            /// Exposes the secret bytes to one closure for decapsulation.
            pub(crate) fn with_exposed<R>(&self, read: impl FnOnce(&[u8; $dk_len]) -> R) -> R {
                self.bytes.with_exposed(read)
            }
        }
    };
}

define_key_types!(MlKem768, MlKem768Params, EncapsulationKey, DecapsulationKey, ENCAPSULATION_KEY_LEN, DECAPSULATION_KEY_LEN);
define_key_types!(MlKem512, MlKem512Params, EncapsulationKey512, DecapsulationKey512, 800, 1632);
define_key_types!(MlKem1024, MlKem1024Params, EncapsulationKey1024, DecapsulationKey1024, 1568, 3168);

/// ML-KEM-768 ciphertext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ciphertext([u8; CIPHERTEXT_LEN]);

/// ML-KEM-768 shared secret; zeroized on drop.
#[derive(Debug)]
pub struct SharedSecret(SecretBytes<SHARED_SECRET_LEN>);

/// ML-KEM-768 key pair.
#[derive(Debug)]
pub struct KeyPair {
    /// Public encapsulation key.
    pub encapsulation: EncapsulationKey,
    /// Secret decapsulation key.
    pub decapsulation: DecapsulationKey,
}

impl Ciphertext {
    /// Borrows the raw encoding.
    #[must_use]
    pub const fn as_slice(&self) -> &[u8; CIPHERTEXT_LEN] {
        &self.0
    }

    /// Parses from a byte slice.
    ///
    /// # Errors
    ///
    /// Returns [`PqError::InvalidLength`] when the slice is not 1088 bytes.
    pub fn from_slice(slice: &[u8]) -> Result<Self, PqError> {
        if slice.len() != CIPHERTEXT_LEN {
            return Err(PqError::InvalidLength);
        }
        let mut bytes = [0_u8; CIPHERTEXT_LEN];
        bytes.copy_from_slice(slice);
        Ok(Self(bytes))
    }
}

impl SharedSecret {
    /// Exposes the secret bytes to a closure.
    pub fn with_exposed<R>(&self, read: impl FnOnce(&[u8; SHARED_SECRET_LEN]) -> R) -> R {
        self.0.with_exposed(read)
    }
}

/// ML-KEM-768 mechanism.
#[derive(Debug, Clone, Copy)]
pub struct MlKem768;

impl MlKem768 {
    /// Generates a key pair from 64 bytes of entropy (`d || z`).
    ///
    /// # Errors
    ///
    /// Returns [`PqError::RandomnessExhausted`] when entropy runs out.
    pub fn generate_keypair(entropy: &mut dyn EntropySource) -> Result<KeyPair, PqError> {
        let mut seed = [0_u8; 64];
        entropy.fill_bytes(&mut seed)?;
        let mut first = [0_u8; 32];
        let mut second = [0_u8; 32];
        first.copy_from_slice(&seed[..32]);
        second.copy_from_slice(&seed[32..]);
        Ok(Self::generate_deterministic(&first, &second))
    }

    /// Generates a key pair from an explicit 64-byte seed (`d || z`).
    ///
    /// Deterministic variant used by known-answer tests; production
    /// callers take entropy through [`MlKem768::generate_keypair`].
    #[must_use]
    pub fn generate_from_seed(seed: &[u8; 64]) -> KeyPair {
        let mut first = [0_u8; 32];
        let mut second = [0_u8; 32];
        first.copy_from_slice(&seed[..32]);
        second.copy_from_slice(&seed[32..]);
        Self::generate_deterministic(&first, &second)
    }

    /// Deterministic key generation (K-PKE keygen plus ML-KEM packing).
    fn generate_deterministic(dkoi: &[u8; 32], zed: &[u8; 32]) -> KeyPair {
        let (encap, decap) = keygen_bytes::<MlKem768Params>(dkoi, zed);
        let mut public = [0_u8; ENCAPSULATION_KEY_LEN];
        let mut secret = [0_u8; DECAPSULATION_KEY_LEN];
        public.copy_from_slice(&encap[..ENCAPSULATION_KEY_LEN]);
        secret.copy_from_slice(&decap[..DECAPSULATION_KEY_LEN]);
        KeyPair {
            encapsulation: EncapsulationKey(public),
            decapsulation: DecapsulationKey { bytes: SecretBytes::new(secret) },
        }
    }

    /// Encapsulates a fresh secret under `encapsulation`.
    ///
    /// # Errors
    ///
    /// Returns [`PqError::InvalidLength`] on a malformed key, or
    /// [`PqError::RandomnessExhausted`] when entropy runs out.
    pub fn encapsulate_secret(
        encapsulation: &EncapsulationKey,
        entropy: &mut dyn EntropySource,
    ) -> Result<(Ciphertext, SharedSecret), PqError> {
        let mut message = [0_u8; 32];
        entropy.fill_bytes(&mut message)?;
        Ok(Self::encapsulate_deterministic(encapsulation, &message))
    }

    /// Deterministic encapsulation (K-PKE encrypt plus Fujisaki-Okamoto).
    ///
    /// Uses the caller-supplied message instead of sampling fresh
    /// randomness; known-answer tests and the rejection re-check rely
    /// on this. Production callers use
    /// [`MlKem768::encapsulate_secret`].
    pub fn encapsulate_deterministic(
        encapsulation: &EncapsulationKey,
        message: &[u8; 32],
    ) -> (Ciphertext, SharedSecret) {
        let (full, key_bar) = encaps_bytes::<MlKem768Params>(encapsulation.as_slice(), message);
        let mut ciphertext_bytes = [0_u8; CIPHERTEXT_LEN];
        ciphertext_bytes.copy_from_slice(&full[..CIPHERTEXT_LEN]);
        (Ciphertext(ciphertext_bytes), SharedSecret(SecretBytes::new(key_bar)))
    }

    /// Decapsulates with implicit rejection.
    ///
    /// Always returns a key: mismatched ciphertexts yield the rejection
    /// key instead of failing, so callers learn nothing.
    pub fn decapsulate_ciphertext(decapsulation: &DecapsulationKey, ciphertext: &Ciphertext) -> SharedSecret {
        let secret = decapsulation.with_exposed(|dk| decaps_bytes::<MlKem768Params>(dk, ciphertext.as_slice()));
        SharedSecret(SecretBytes::new(secret))
    }
}

impl PqKem for MlKem768 {
    const ENCAPSULATION_KEY_LEN: usize = ENCAPSULATION_KEY_LEN;
    const DECAPSULATION_KEY_LEN: usize = DECAPSULATION_KEY_LEN;
    const CIPHERTEXT_LEN: usize = CIPHERTEXT_LEN;
    const SHARED_SECRET_LEN: usize = SHARED_SECRET_LEN;

    fn generate(
        entropy: &mut dyn EntropySource,
        decapsulation_key_out: &mut [u8],
        encapsulation_key_out: &mut [u8],
    ) -> Result<(), PqError> {
        if decapsulation_key_out.len() != <Self as PqKem>::DECAPSULATION_KEY_LEN
            || encapsulation_key_out.len() != <Self as PqKem>::ENCAPSULATION_KEY_LEN
        {
            return Err(PqError::InvalidLength);
        }
        let pair = Self::generate_keypair(entropy)?;
        encapsulation_key_out.copy_from_slice(pair.encapsulation.as_slice());
        let raw = pair.decapsulation.as_slice();
        decapsulation_key_out.copy_from_slice(&raw);
        Ok(())
    }

    fn encapsulate(
        encapsulation_key: &[u8],
        entropy: &mut dyn EntropySource,
        ciphertext_out: &mut [u8],
        shared_secret_out: &mut [u8],
    ) -> Result<(), PqError> {
        if encapsulation_key.len() != <Self as PqKem>::ENCAPSULATION_KEY_LEN
            || ciphertext_out.len() != <Self as PqKem>::CIPHERTEXT_LEN
            || shared_secret_out.len() != <Self as PqKem>::SHARED_SECRET_LEN
        {
            return Err(PqError::InvalidLength);
        }
        let encapsulation = EncapsulationKey::from_slice(encapsulation_key)?;
        let (ciphertext, secret) = Self::encapsulate_secret(&encapsulation, entropy)?;
        ciphertext_out.copy_from_slice(ciphertext.as_slice());
        secret.with_exposed(|bytes| shared_secret_out.copy_from_slice(bytes));
        Ok(())
    }

    fn decapsulate(
        decapsulation_key: &[u8],
        ciphertext: &[u8],
        shared_secret_out: &mut [u8],
    ) -> Result<(), PqError> {
        if decapsulation_key.len() != <Self as PqKem>::DECAPSULATION_KEY_LEN
            || ciphertext.len() != <Self as PqKem>::CIPHERTEXT_LEN
            || shared_secret_out.len() != <Self as PqKem>::SHARED_SECRET_LEN
        {
            return Err(PqError::InvalidLength);
        }
        let decapsulation = DecapsulationKey::try_from_slice(decapsulation_key)?;
        let ciphertext = Ciphertext::from_slice(ciphertext)?;
        let secret = Self::decapsulate_ciphertext(&decapsulation, &ciphertext);
        secret.with_exposed(|bytes| shared_secret_out.copy_from_slice(bytes));
        Ok(())
    }
}

macro_rules! implement_level {
    ($level:ident, $ek:ident, $dk:ident) => {
        impl $level {
            /// Derives a key pair from an explicit 64-byte seed (`d || z`).
            ///
            /// # Errors
            ///
            /// Returns [`PqError::InvalidLength`] when a buffer has the wrong size.
            pub fn generate_from_seed(
                seed: &[u8; 64],
                encapsulation_out: &mut [u8; <$level as MlKemParams>::ENCAPSULATION_KEY_LEN],
                decapsulation_out: &mut [u8; <$level as MlKemParams>::DECAPSULATION_KEY_LEN],
            ) -> Result<(), PqError> {
                if encapsulation_out.len() != <$level as MlKemParams>::ENCAPSULATION_KEY_LEN
                    || decapsulation_out.len() != <$level as MlKemParams>::DECAPSULATION_KEY_LEN
                {
                    return Err(PqError::InvalidLength);
                }
                let mut first = [0_u8; 32];
                let mut second = [0_u8; 32];
                first.copy_from_slice(&seed[..32]);
                second.copy_from_slice(&seed[32..]);
                let (public, secret) = keygen_bytes::<$level>(&first, &second);
                encapsulation_out.copy_from_slice(
                    &public[..<$level as MlKemParams>::ENCAPSULATION_KEY_LEN],
                );
                decapsulation_out.copy_from_slice(
                    &secret[..<$level as MlKemParams>::DECAPSULATION_KEY_LEN],
                );
                Ok(())
            }

            /// Encapsulates with a caller-supplied 32-byte message.
            ///
            /// # Errors
            ///
            /// Returns [`PqError::InvalidLength`] on a length mismatch or
            /// [`PqError::InvalidEncoding`] on an unreduced `ek` coefficient.
            pub fn encapsulate_deterministic(
                encapsulation: &[u8],
                message: &[u8; 32],
                ciphertext_out: &mut [u8; <$level as MlKemParams>::CIPHERTEXT_LEN],
                shared_secret_out: &mut [u8; 32],
            ) -> Result<(), PqError> {
                if ciphertext_out.len() != <$level as MlKemParams>::CIPHERTEXT_LEN
                    || shared_secret_out.len() != 32
                {
                    return Err(PqError::InvalidLength);
                }
                let encapsulation = $ek::from_slice(encapsulation)?;
                let (full, secret) = encaps_bytes::<$level>(encapsulation.as_slice(), message);
                ciphertext_out.copy_from_slice(
                    &full[..<$level as MlKemParams>::CIPHERTEXT_LEN],
                );
                shared_secret_out.copy_from_slice(&secret);
                Ok(())
            }

            /// Decapsulates with implicit rejection.
            ///
            /// # Errors
            ///
            /// Returns [`PqError::InvalidLength`] on a length mismatch or
            /// [`PqError::InvalidEncoding`] when the embedded `H(ek)` is corrupt.
            pub fn decapsulate_ciphertext(
                decapsulation: &[u8],
                ciphertext: &[u8],
            ) -> Result<[u8; 32], PqError> {
                if ciphertext.len() != <$level as MlKemParams>::CIPHERTEXT_LEN {
                    return Err(PqError::InvalidLength);
                }
                let decapsulation = $dk::try_from_slice(decapsulation)?;
                Ok(decapsulation.with_exposed(|dk| decaps_bytes::<$level>(dk, ciphertext)))
            }
        }

        impl PqKem for $level {
            const ENCAPSULATION_KEY_LEN: usize = <$level as MlKemParams>::ENCAPSULATION_KEY_LEN;
            const DECAPSULATION_KEY_LEN: usize = <$level as MlKemParams>::DECAPSULATION_KEY_LEN;
            const CIPHERTEXT_LEN: usize = <$level as MlKemParams>::CIPHERTEXT_LEN;
            const SHARED_SECRET_LEN: usize = <$level as MlKemParams>::SHARED_SECRET_LEN;

            fn generate(
                entropy: &mut dyn EntropySource,
                decapsulation_key_out: &mut [u8],
                encapsulation_key_out: &mut [u8],
            ) -> Result<(), PqError> {
                let mut seed = [0_u8; 64];
                entropy.fill_bytes(&mut seed)?;
                let mut public = [0_u8; <Self as PqKem>::ENCAPSULATION_KEY_LEN];
                let mut secret = [0_u8; <Self as PqKem>::DECAPSULATION_KEY_LEN];
                Self::generate_from_seed(&seed, &mut public, &mut secret)?;
                encapsulation_key_out.copy_from_slice(&public);
                decapsulation_key_out.copy_from_slice(&secret);
                Ok(())
            }

            fn encapsulate(
                encapsulation_key: &[u8],
                entropy: &mut dyn EntropySource,
                ciphertext_out: &mut [u8],
                shared_secret_out: &mut [u8],
            ) -> Result<(), PqError> {
                let mut message = [0_u8; 32];
                entropy.fill_bytes(&mut message)?;
                let mut ciphertext = [0_u8; <Self as PqKem>::CIPHERTEXT_LEN];
                let mut secret = [0_u8; <Self as PqKem>::SHARED_SECRET_LEN];
                Self::encapsulate_deterministic(
                    encapsulation_key,
                    &message,
                    &mut ciphertext,
                    &mut secret,
                )?;
                ciphertext_out.copy_from_slice(&ciphertext);
                shared_secret_out.copy_from_slice(&secret);
                Ok(())
            }

            fn decapsulate(
                decapsulation_key: &[u8],
                ciphertext: &[u8],
                shared_secret_out: &mut [u8],
            ) -> Result<(), PqError> {
                let secret = Self::decapsulate_ciphertext(decapsulation_key, ciphertext)?;
                shared_secret_out.copy_from_slice(&secret);
                Ok(())
            }
        }
    };
}

implement_level!(MlKem512, EncapsulationKey512, DecapsulationKey512);
implement_level!(MlKem1024, EncapsulationKey1024, DecapsulationKey1024);
