//! X-Wing hybrid KEM: X25519 plus ML-KEM-768 (draft-irtf-cfrg-xwing-kem).
//!
//! A key pair grows from a 32-byte seed expanded with `SHAKE256` into
//! ML-KEM material (`d || z`) and an X25519 secret. Encapsulation mixes
//! a fresh ephemeral X25519 exchange with an ML-KEM encapsulation and
//! folds both shared secrets through `SHA3-256` with the domain label
//! below. Decapsulation rejects an all-zero X25519 share with a
//! deterministic PRF secret instead of the draft's combiner over a zero
//! share: a deliberate fail-closed divergence documented above.
//! A strict CFRG-draft peer is therefore not interoperable for that narrow
//! input class; no such claim is made here.
//!
//! # Examples
//!
//! ```
//! use orion_pq::xwing::MlKem768XWing;
//! use orion_pq::traits::EntropySource;
//! use orion_pq::PqError;
//!
//! struct Fixed(u8);
//! impl EntropySource for Fixed {
//!     fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), PqError> {
//!         for slot in out.iter_mut() {
//!             *slot = self.0;
//!         }
//!         Ok(())
//!     }
//! }
//!
//! let pair = MlKem768XWing::generate_keypair(&mut Fixed(9)).expect("fixed entropy");
//! assert_eq!(pair.encapsulation.as_slice().len(), 1216, "ek length");
//! ```

use crate::ml_kem;
use crate::shake::{Shake256, sha3_256};
use crate::traits::{EntropySource, PqKem};
use crate::x25519::{X25519PublicKey, X25519SecretKey};
use crate::zeroize::Zeroing;
use crate::PqError;
use orion_crypto::SecretBytes;

/// Encapsulation key length in bytes (1184 + 32).
pub const ENCAPSULATION_KEY_LEN: usize = 1216;
/// Decapsulation key length in bytes (the 32-byte seed).
pub const DECAPSULATION_KEY_LEN: usize = 32;
/// Ciphertext length in bytes (1088 + 32).
pub const CIPHERTEXT_LEN: usize = 1120;
/// Shared secret length in bytes.
pub const SHARED_SECRET_LEN: usize = 32;
/// Encapsulation randomness in bytes (message plus ephemeral secret).
pub const ENCAPSULATION_RANDOMNESS_LEN: usize = 64;

/// Domain separation label: `\`, `.`, `/`, `/`, `^`, `\`.
const LABEL: [u8; 6] = [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c];

/// X-Wing encapsulation (public) key: ML-KEM `ek` followed by `pk_x`.
#[derive(Debug, Clone)]
pub struct EncapsulationKey([u8; ENCAPSULATION_KEY_LEN]);

/// X-Wing decapsulation key; the seed erases itself on drop.
#[derive(Debug)]
pub struct DecapsulationKey {
    /// Original 32-byte seed, erased on drop.
    seed: SecretBytes<DECAPSULATION_KEY_LEN>,
    /// Encapsulation key derived from the seed.
    encapsulation: EncapsulationKey,
    /// Expanded ML-KEM decapsulation key (cached at generation).
    mlkem: ml_kem::DecapsulationKey,
    /// X25519 secret half.
    x_secret: SecretBytes<32>,
}

/// X-Wing ciphertext: ML-KEM `ct` followed by the ephemeral X25519 key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ciphertext([u8; CIPHERTEXT_LEN]);

/// X-Wing shared secret; zeroized on drop.
#[derive(Debug, Clone)]
pub struct SharedSecret(SecretBytes<SHARED_SECRET_LEN>);

/// X-Wing key pair.
#[derive(Debug)]
pub struct KeyPair {
    /// Public encapsulation key.
    pub encapsulation: EncapsulationKey,
    /// Secret decapsulation key.
    pub decapsulation: DecapsulationKey,
}

impl EncapsulationKey {
    /// Borrows the raw encoding.
    #[must_use]
    pub const fn as_slice(&self) -> &[u8; ENCAPSULATION_KEY_LEN] {
        &self.0
    }

    /// Parses from a byte slice.
    ///
    /// # Errors
    ///
    /// Returns [`PqError::InvalidLength`] when the slice is not 1216 bytes.
    pub fn from_slice(slice: &[u8]) -> Result<Self, PqError> {
        if slice.len() != ENCAPSULATION_KEY_LEN {
            return Err(PqError::InvalidLength);
        }
        let mut bytes = [0_u8; ENCAPSULATION_KEY_LEN];
        bytes.copy_from_slice(slice);
        Ok(Self(bytes))
    }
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
    /// Returns [`PqError::InvalidLength`] when the slice is not 1120 bytes.
    pub fn from_slice(slice: &[u8]) -> Result<Self, PqError> {
        if slice.len() != CIPHERTEXT_LEN {
            return Err(PqError::InvalidLength);
        }
        let mut bytes = [0_u8; CIPHERTEXT_LEN];
        bytes.copy_from_slice(slice);
        Ok(Self(bytes))
    }
}

impl DecapsulationKey {
    /// Copies the original 32-byte seed out (handle with care).
    #[must_use]
    pub fn as_seed(&self) -> [u8; DECAPSULATION_KEY_LEN] {
        let mut out = [0_u8; DECAPSULATION_KEY_LEN];
        self.seed.copy_into(&mut out);
        out
    }

    /// Copies the seed into a caller buffer for internal rejection paths.
    pub(crate) fn seed_into(&self, out: &mut [u8; DECAPSULATION_KEY_LEN]) {
        self.seed.copy_into(out);
    }
}

impl SharedSecret {
    /// Exposes the secret bytes to a closure.
    pub fn with_exposed<R>(&self, read: impl FnOnce(&[u8; SHARED_SECRET_LEN]) -> R) -> R {
        self.0.with_exposed(read)
    }
}

/// X-Wing hybrid mechanism.
#[derive(Debug, Clone, Copy)]
pub struct MlKem768XWing;

impl MlKem768XWing {
    /// Generates a key pair from 32 bytes of entropy (the seed).
    ///
    /// # Errors
    ///
    /// Returns [`PqError::RandomnessExhausted`] when entropy runs out.
    pub fn generate_keypair(entropy: &mut dyn EntropySource) -> Result<KeyPair, PqError> {
        let mut seed = [0_u8; 32];
        entropy.fill_bytes(&mut seed)?;
        Ok(Self::generate_from_seed(&seed))
    }

    /// Deterministic key generation from the 32-byte seed.
    #[must_use]
    pub fn generate_from_seed(seed: &[u8; 32]) -> KeyPair {
        let expanded = expand_seed(seed);
        let pair = ml_kem::MlKem768::generate_from_seed(&expanded.mlkem_seed);
        let x_secret = X25519SecretKey::from_bytes(expanded.x_secret);
        let mut encapsulation = [0_u8; ENCAPSULATION_KEY_LEN];
        encapsulation[..1184].copy_from_slice(pair.encapsulation.as_slice());
        encapsulation[1184..].copy_from_slice(x_secret.public_key().as_bytes());
        KeyPair {
            encapsulation: EncapsulationKey(encapsulation),
            decapsulation: DecapsulationKey {
                seed: SecretBytes::new(*seed),
                encapsulation: EncapsulationKey(encapsulation),
                mlkem: pair.decapsulation,
                x_secret: SecretBytes::new(expanded.x_secret),
            },
        }
    }

    /// Encapsulates a fresh secret under `encapsulation`.
    ///
    /// # Errors
    ///
    /// Returns [`PqError::InvalidLength`] on a malformed key,
    /// [`PqError::AllZeroSharedSecret`] on a small-order peer share, or
    /// [`PqError::RandomnessExhausted`] when entropy runs out.
    pub fn encapsulate_secret(
        encapsulation: &EncapsulationKey,
        entropy: &mut dyn EntropySource,
    ) -> Result<(Ciphertext, SharedSecret), PqError> {
        let mut randomness = [0_u8; ENCAPSULATION_RANDOMNESS_LEN];
        entropy.fill_bytes(&mut randomness)?;
        Self::encapsulate_deterministic(encapsulation, &randomness)
    }

    /// Deterministic encapsulation from 64 bytes (`m || ephemeral secret`).
    ///
    /// # Errors
    ///
    /// Returns [`PqError::InvalidLength`] on a malformed key or
    /// [`PqError::AllZeroSharedSecret`] on a small-order peer share.
    pub fn encapsulate_deterministic(
        encapsulation: &EncapsulationKey,
        randomness: &[u8; ENCAPSULATION_RANDOMNESS_LEN],
    ) -> Result<(Ciphertext, SharedSecret), PqError> {
        let mut message = Zeroing([0_u8; 32]);
        let mut ephemeral = Zeroing([0_u8; 32]);
        message.copy_from_slice(&randomness[..32]);
        ephemeral.copy_from_slice(&randomness[32..]);
        let mlkem_ek = ml_kem::EncapsulationKey::from_slice(&encapsulation.0[..1184])?;
        let mut peer_bytes = [0_u8; 32];
        peer_bytes.copy_from_slice(&encapsulation.0[1184..]);
        let peer = X25519PublicKey::from_bytes(peer_bytes);
        let (cipher_m, secret_m) = ml_kem::MlKem768::encapsulate_deterministic(&mlkem_ek, &message);
        let mut scalar = [0_u8; 32];
        scalar.copy_from_slice(&ephemeral[..]);
        let ephemeral_key = X25519SecretKey::from_bytes(scalar);
        let ephemeral_public = ephemeral_key.public_key();
        let shared_x = Zeroing(ephemeral_key.agree(&peer)?);
        let mut secret_m_bytes = Zeroing([0_u8; 32]);
        secret_m.with_exposed(|bytes| secret_m_bytes.copy_from_slice(bytes));
        let combined = combine(&secret_m_bytes, &shared_x, ephemeral_public.as_bytes(), &peer_bytes);
        let mut ciphertext = [0_u8; CIPHERTEXT_LEN];
        ciphertext[..1088].copy_from_slice(cipher_m.as_slice());
        ciphertext[1088..].copy_from_slice(ephemeral_public.as_bytes());
        let mut output = [0_u8; 32];
        output.copy_from_slice(&combined[..]);
        Ok((Ciphertext(ciphertext), SharedSecret(SecretBytes::new(output))))
    }

    /// Decapsulates with implicit rejection inherited from ML-KEM.
    ///
    /// A small-order `ct_X` never fails: it yields a pseudorandom secret
    /// bound to the decapsulation seed and the whole ciphertext, so no
    /// decapsulation-failure oracle exists.
    ///
    /// # Errors
    ///
    /// Returns [`PqError::InvalidLength`] only on a malformed ciphertext.
    pub fn decapsulate_ciphertext(decapsulation: &DecapsulationKey, ciphertext: &Ciphertext) -> Result<SharedSecret, PqError> {
        let mut cipher_m = [0_u8; 1088];
        cipher_m.copy_from_slice(&ciphertext.0[..1088]);
        let cipher_m = ml_kem::Ciphertext::from_slice(&cipher_m)?;
        let mut ephemeral_bytes = [0_u8; 32];
        ephemeral_bytes.copy_from_slice(&ciphertext.0[1088..]);
        let ephemeral = X25519PublicKey::from_bytes(ephemeral_bytes);
        let mut x_secret = Zeroing([0_u8; 32]);
        decapsulation.x_secret.copy_into(&mut x_secret);
        let mut scalar = [0_u8; 32];
        scalar.copy_from_slice(&x_secret[..]);
        let secret_m =
            ml_kem::MlKem768::decapsulate_ciphertext(&decapsulation.mlkem, &cipher_m);
        let shared_x = X25519SecretKey::from_bytes(scalar).agree_raw(&ephemeral);
        x_secret.fill(0);
        let mut accumulator = 0_u8;
        for byte in shared_x {
            accumulator |= byte;
        }
        if accumulator == 0 {
            let mut reject = Zeroing([0_u8; 32]);
            decapsulation.seed_into(&mut reject);
            let mut sponge = Shake256::new();
            sponge.absorb(b"orion/xwing/reject/");
            sponge.absorb(&reject[..]);
            sponge.absorb(&ciphertext.0);
            sponge.squeeze(&mut reject[..]);
            let mut output = [0_u8; 32];
            output.copy_from_slice(&reject[..]);
            return Ok(SharedSecret(SecretBytes::new(output)));
        }
        let mut secret_m_bytes = Zeroing([0_u8; 32]);
        secret_m.with_exposed(|bytes| secret_m_bytes.copy_from_slice(bytes));
        let mut peer_bytes = Zeroing([0_u8; 32]);
        peer_bytes.copy_from_slice(&decapsulation.encapsulation.0[1184..]);
        let combined = Zeroing(combine(&secret_m_bytes, &shared_x, &ephemeral_bytes, &peer_bytes));
        let mut output = [0_u8; 32];
        output.copy_from_slice(&combined[..]);
        Ok(SharedSecret(SecretBytes::new(output)))
    }
}

impl PqKem for MlKem768XWing {
    const ENCAPSULATION_KEY_LEN: usize = ENCAPSULATION_KEY_LEN;
    const DECAPSULATION_KEY_LEN: usize = DECAPSULATION_KEY_LEN;
    const CIPHERTEXT_LEN: usize = CIPHERTEXT_LEN;
    const SHARED_SECRET_LEN: usize = SHARED_SECRET_LEN;

    fn generate(
        entropy: &mut dyn EntropySource,
        decapsulation_key_out: &mut [u8],
        encapsulation_key_out: &mut [u8],
    ) -> Result<(), PqError> {
        if decapsulation_key_out.len() != Self::DECAPSULATION_KEY_LEN
            || encapsulation_key_out.len() != Self::ENCAPSULATION_KEY_LEN
        {
            return Err(PqError::InvalidLength);
        }
        let pair = Self::generate_keypair(entropy)?;
        let mut seed = [0_u8; 32];
        pair.decapsulation.seed.copy_into(&mut seed);
        decapsulation_key_out.copy_from_slice(&seed);
        encapsulation_key_out.copy_from_slice(pair.encapsulation.as_slice());
        Ok(())
    }

    fn encapsulate(
        encapsulation_key: &[u8],
        entropy: &mut dyn EntropySource,
        ciphertext_out: &mut [u8],
        shared_secret_out: &mut [u8],
    ) -> Result<(), PqError> {
        if encapsulation_key.len() != Self::ENCAPSULATION_KEY_LEN
            || ciphertext_out.len() != Self::CIPHERTEXT_LEN
            || shared_secret_out.len() != Self::SHARED_SECRET_LEN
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
        if decapsulation_key.len() != Self::DECAPSULATION_KEY_LEN
            || ciphertext.len() != Self::CIPHERTEXT_LEN
            || shared_secret_out.len() != Self::SHARED_SECRET_LEN
        {
            return Err(PqError::InvalidLength);
        }
        let mut seed = [0_u8; 32];
        seed.copy_from_slice(decapsulation_key);
        let decapsulation = Self::generate_from_seed(&seed).decapsulation;
        let ciphertext = Ciphertext::from_slice(ciphertext)?;
        let secret = Self::decapsulate_ciphertext(&decapsulation, &ciphertext)?;
        secret.with_exposed(|bytes| shared_secret_out.copy_from_slice(bytes));
        Ok(())
    }
}

/// Folds both shared secrets with the transcript into 32 bytes.
///
/// `SHA3-256(ss_m || ss_x || ct_x || pk_x || LABEL)`.
fn combine(
    secret_m: &[u8; 32],
    secret_x: &[u8; 32],
    cipher_x: &[u8; 32],
    public_x: &[u8; 32],
) -> [u8; 32] {
    let mut input = [0_u8; 134];
    input[..32].copy_from_slice(secret_m);
    input[32..64].copy_from_slice(secret_x);
    input[64..96].copy_from_slice(cipher_x);
    input[96..128].copy_from_slice(public_x);
    input[128..].copy_from_slice(&LABEL);
    sha3_256(&input)
}

/// Expanded seed material: ML-KEM seed plus the X25519 secret.
struct ExpandedSeed {
    /// 64-byte ML-KEM seed (`d || z`).
    mlkem_seed: [u8; 64],
    /// 32-byte X25519 secret.
    x_secret: [u8; 32],
}

/// Expands the 32-byte seed with `SHAKE256` into 96 bytes.
fn expand_seed(seed: &[u8; 32]) -> ExpandedSeed {
    let mut out = [0_u8; 96];
    crate::shake::shake256_once(seed, &mut out);
    let mut mlkem_seed = [0_u8; 64];
    let mut x_secret = [0_u8; 32];
    mlkem_seed.copy_from_slice(&out[..64]);
    x_secret.copy_from_slice(&out[64..]);
    ExpandedSeed { mlkem_seed, x_secret }
}
