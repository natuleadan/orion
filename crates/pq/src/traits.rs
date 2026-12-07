//! Sovereign plug for post-quantum providers.
//!
//! These traits are the generic interface: native `ML-KEM` / `ML-DSA`
//! implementations and any external crate plug into the same shape.
//! Interoperability is by standard vectors, never by shared concrete
//! types, and this crate keeps zero post-quantum dependencies so a third
//! party brings its own.
//!
//! # Examples
//!
//! ```
//! use orion_pq::fake::{CounterEntropy, FakeKem};
//! use orion_pq::traits::PqKem;
//!
//! let mut entropy = CounterEntropy::new(1);
//! let mut decap = [0_u8; FakeKem::DECAPSULATION_KEY_LEN];
//! let mut encap = [0_u8; FakeKem::ENCAPSULATION_KEY_LEN];
//! assert!(
//!     FakeKem::generate(&mut entropy, &mut decap, &mut encap).is_ok(),
//!     "lengths match"
//! );
//! ```

use crate::error::PqError;

/// Byte source for key generation and encapsulation.
///
/// Production callers feed operating-system or hardware randomness;
/// tests feed a fixed seed so suites stay deterministic and offline.
/// Implementations must fill the whole buffer or fail closed.
///
/// # Examples
///
/// ```
/// use orion_pq::{PqError, traits::EntropySource};
///
/// struct ZeroEntropy;
///
/// impl EntropySource for ZeroEntropy {
///     fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), PqError> {
///         for slot in out.iter_mut() {
///             *slot = 0;
///         }
///         Ok(())
///     }
/// }
/// ```
pub trait EntropySource {
    /// Fills `out` completely with fresh bytes.
    ///
    /// # Errors
    ///
    /// Returns [`PqError::RandomnessExhausted`] when no more bytes exist.
    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), PqError>;
}

/// Key-encapsulation mechanism interface (ML-KEM shape, X-Wing ready).
///
/// All lengths are fixed per implementor and checked on every call.
/// Secrets travel in caller buffers; this trait never allocates.
pub trait PqKem {
    /// Length of an encapsulation (public) key in bytes.
    const ENCAPSULATION_KEY_LEN: usize;
    /// Length of a decapsulation (secret) key in bytes.
    const DECAPSULATION_KEY_LEN: usize;
    /// Length of a ciphertext in bytes.
    const CIPHERTEXT_LEN: usize;
    /// Length of the shared secret in bytes.
    const SHARED_SECRET_LEN: usize;

    /// Generates a fresh key pair into the two output buffers.
    ///
    /// # Errors
    ///
    /// Returns [`PqError::InvalidLength`] when a buffer length mismatches,
    /// or [`PqError::RandomnessExhausted`] when entropy runs out.
    fn generate(
        entropy: &mut dyn EntropySource,
        decapsulation_key_out: &mut [u8],
        encapsulation_key_out: &mut [u8],
    ) -> Result<(), PqError>;

    /// Encapsulates a fresh shared secret under `encapsulation_key`.
    ///
    /// # Errors
    ///
    /// Returns [`PqError::InvalidLength`] on any length mismatch, or
    /// [`PqError::RandomnessExhausted`] when entropy runs out.
    fn encapsulate(
        encapsulation_key: &[u8],
        entropy: &mut dyn EntropySource,
        ciphertext_out: &mut [u8],
        shared_secret_out: &mut [u8],
    ) -> Result<(), PqError>;

    /// Decapsulates `ciphertext` with the secret key, fail-closed.
    ///
    /// Rejections reveal nothing about why they failed.
    ///
    /// # Errors
    ///
    /// Returns [`PqError::InvalidLength`] on any length mismatch, or
    /// [`PqError::DecapsulationFailed`] when the ciphertext is rejected.
    fn decapsulate(
        decapsulation_key: &[u8],
        ciphertext: &[u8],
        shared_secret_out: &mut [u8],
    ) -> Result<(), PqError>;
}

/// Digital-signature interface (ML-DSA shape).
///
/// Verification is fail-closed and reveals nothing beyond pass or fail.
pub trait PqSignature {
    /// Length of a public (verification) key in bytes.
    const PUBLIC_KEY_LEN: usize;
    /// Length of a secret (signing) key in bytes.
    const SECRET_KEY_LEN: usize;
    /// Length of a signature in bytes.
    const SIGNATURE_LEN: usize;

    /// Generates a fresh signing key pair into the two output buffers.
    ///
    /// # Errors
    ///
    /// Returns [`PqError::InvalidLength`] when a buffer length mismatches,
    /// or [`PqError::RandomnessExhausted`] when entropy runs out.
    fn generate(
        entropy: &mut dyn EntropySource,
        secret_key_out: &mut [u8],
        public_key_out: &mut [u8],
    ) -> Result<(), PqError>;

    /// Signs `message` with the secret key into `signature_out`.
    ///
    /// # Errors
    ///
    /// Returns [`PqError::InvalidLength`] on any length mismatch, or
    /// [`PqError::RandomnessExhausted`] when signing needs randomness
    /// and entropy runs out.
    fn sign(
        secret_key: &[u8],
        message: &[u8],
        signature_out: &mut [u8],
    ) -> Result<(), PqError>;

    /// Verifies `signature` over `message`, fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`PqError::InvalidLength`] on any length mismatch, or
    /// [`PqError::InvalidSignature`] when verification fails.
    fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), PqError>;
}

/// Hybrid combiner interface (X-Wing shape).
///
/// Takes one classical shared secret (for example X25519 output) and one
/// post-quantum shared secret and folds them into a single secret.
/// The combiner itself is not cryptographic agility: each phase pins one
/// construction and its test vectors.
pub trait PqHybrid {
    /// Length of the classical input in bytes.
    const CLASSICAL_LEN: usize;
    /// Length of the post-quantum input in bytes.
    const POST_QUANTUM_LEN: usize;
    /// Length of the combined output in bytes.
    const COMBINED_LEN: usize;

    /// Folds both inputs into `combined_out`, fail-closed on lengths.
    ///
    /// # Errors
    ///
    /// Returns [`PqError::InvalidLength`] on any length mismatch.
    fn combine(
        classical: &[u8],
        post_quantum: &[u8],
        combined_out: &mut [u8],
    ) -> Result<(), PqError>;
}
