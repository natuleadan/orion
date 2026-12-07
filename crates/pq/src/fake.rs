//! Test-only fake providers proving the [`crate::traits`] socket.
//!
//! These types are deterministic, dependency-free, and interoperable
//! with nothing. They exist so the plug itself is tested: any external
//! crate implements the same traits and slots in where a fake slots in.
//! Never use them in production; the combiner below is a placeholder
//! XOR and the KEM has no lattice inside.
//!
//! # Examples
//!
//! ```
//! use orion_pq::fake::{CounterEntropy, FakeKem};
//! use orion_pq::traits::PqKem;
//!
//! let mut entropy = CounterEntropy::new(7);
//! let mut decap = [0_u8; FakeKem::DECAPSULATION_KEY_LEN];
//! let mut encap = [0_u8; FakeKem::ENCAPSULATION_KEY_LEN];
//! assert!(
//!     FakeKem::generate(&mut entropy, &mut decap, &mut encap).is_ok(),
//!     "fake generates"
//! );
//! ```

use crate::error::PqError;
use crate::traits::{EntropySource, PqHybrid, PqKem, PqSignature};

/// Deterministic byte source for tests (counter-based, infallible).
#[derive(Debug, Clone, Copy)]
pub struct CounterEntropy {
    /// Next counter value emitted.
    next: u64,
}

impl CounterEntropy {
    /// Creates a counter source starting at `seed`.
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self { next: seed }
    }
}

impl EntropySource for CounterEntropy {
    fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), PqError> {
        for (index, slot) in out.iter_mut().enumerate() {
            let position = u64::try_from(index).unwrap_or(0);
            let mixed = self.next.wrapping_add(position);
            *slot = u8::try_from(mixed & 0xff).unwrap_or(0);
        }
        self.next = self.next.wrapping_add(1);
        Ok(())
    }
}

/// Deterministic fake KEM (32-byte lengths, XOR construction).
///
/// Key generation copies entropy into the secret key and mirrors it as
/// the public key. Encapsulation picks fresh randomness as the
/// ciphertext and derives the secret as `encap_key XOR randomness`.
/// Decapsulation mirrors it and rejects the all-zero ciphertext
/// fail-closed, mirroring the X25519 small-order rule.
#[derive(Debug, Clone, Copy)]
pub struct FakeKem;

impl PqKem for FakeKem {
    const ENCAPSULATION_KEY_LEN: usize = 32;
    const DECAPSULATION_KEY_LEN: usize = 32;
    const CIPHERTEXT_LEN: usize = 32;
    const SHARED_SECRET_LEN: usize = 32;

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
        entropy.fill_bytes(decapsulation_key_out)?;
        encapsulation_key_out.copy_from_slice(decapsulation_key_out);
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
        entropy.fill_bytes(ciphertext_out)?;
        for index in 0..Self::SHARED_SECRET_LEN {
            shared_secret_out[index] = encapsulation_key[index] ^ ciphertext_out[index];
        }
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
        let mut acc = 0_u8;
        for byte in ciphertext {
            acc |= *byte;
        }
        if acc == 0 {
            return Err(PqError::DecapsulationFailed);
        }
        for index in 0..Self::SHARED_SECRET_LEN {
            shared_secret_out[index] = decapsulation_key[index] ^ ciphertext[index];
        }
        Ok(())
    }
}

/// Deterministic fake signature scheme (32-byte keys, 64-byte signatures).
///
/// The public key mirrors the secret key. Signing folds the message
/// over the secret with a fixed stride; verification recomputes and
/// compares in fixed work and rejects mismatches fail-closed.
#[derive(Debug, Clone, Copy)]
pub struct FakeSignature;

impl PqSignature for FakeSignature {
    const PUBLIC_KEY_LEN: usize = 32;
    const SECRET_KEY_LEN: usize = 32;
    const SIGNATURE_LEN: usize = 64;

    fn generate(
        entropy: &mut dyn EntropySource,
        secret_key_out: &mut [u8],
        public_key_out: &mut [u8],
    ) -> Result<(), PqError> {
        if secret_key_out.len() != Self::SECRET_KEY_LEN
            || public_key_out.len() != Self::PUBLIC_KEY_LEN
        {
            return Err(PqError::InvalidLength);
        }
        entropy.fill_bytes(secret_key_out)?;
        public_key_out.copy_from_slice(secret_key_out);
        Ok(())
    }

    fn sign(
        secret_key: &[u8],
        message: &[u8],
        signature_out: &mut [u8],
    ) -> Result<(), PqError> {
        if secret_key.len() != Self::SECRET_KEY_LEN
            || signature_out.len() != Self::SIGNATURE_LEN
        {
            return Err(PqError::InvalidLength);
        }
        for index in 0..Self::SIGNATURE_LEN {
            let key_byte = secret_key[index % Self::SECRET_KEY_LEN];
            let msg_byte = if message.is_empty() {
                0
            } else {
                message[index % message.len()]
            };
            let domain = u8::try_from(Self::SIGNATURE_LEN).unwrap_or(0);
            signature_out[index] = key_byte ^ msg_byte ^ domain;
        }
        Ok(())
    }

    fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), PqError> {
        if public_key.len() != Self::PUBLIC_KEY_LEN || signature.len() != Self::SIGNATURE_LEN {
            return Err(PqError::InvalidLength);
        }
        let mut expected = [0_u8; Self::SIGNATURE_LEN];
        Self::sign(public_key, message, &mut expected[..])?;
        let mut acc = 0_u8;
        for index in 0..Self::SIGNATURE_LEN {
            acc |= expected[index] ^ signature[index];
        }
        if acc == 0 {
            Ok(())
        } else {
            Err(PqError::InvalidSignature)
        }
    }
}

/// Placeholder XOR combiner proving the [`PqHybrid`] socket.
///
/// Output is `classical XOR post_quantum` truncated to 32 bytes.
/// This demonstrates plumbing only; the production X-Wing combiner with
/// its standard vectors must not be confused with this fake.
#[derive(Debug, Clone, Copy)]
pub struct FakeHybrid;

impl PqHybrid for FakeHybrid {
    const CLASSICAL_LEN: usize = 32;
    const POST_QUANTUM_LEN: usize = 32;
    const COMBINED_LEN: usize = 32;

    fn combine(
        classical: &[u8],
        post_quantum: &[u8],
        combined_out: &mut [u8],
    ) -> Result<(), PqError> {
        if classical.len() != Self::CLASSICAL_LEN
            || post_quantum.len() != Self::POST_QUANTUM_LEN
            || combined_out.len() != Self::COMBINED_LEN
        {
            return Err(PqError::InvalidLength);
        }
        for index in 0..Self::COMBINED_LEN {
            combined_out[index] = classical[index] ^ post_quantum[index];
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{CounterEntropy, FakeHybrid, FakeKem, FakeSignature};
    use crate::traits::{EntropySource, PqHybrid, PqKem, PqSignature};

    #[test]
    fn counter_entropy_advances() {
        let mut entropy = CounterEntropy::new(0);
        let mut first = [0_u8; 4];
        let mut second = [0_u8; 4];
        assert!(entropy.fill_bytes(&mut first).is_ok(), "fills");
        assert!(entropy.fill_bytes(&mut second).is_ok(), "fills again");
        assert_ne!(first, second, "counter advances");
    }

    #[test]
    fn fake_kem_round_trip_matches() {
        let mut entropy = CounterEntropy::new(11);
        let mut decap = [0_u8; FakeKem::DECAPSULATION_KEY_LEN];
        let mut encap = [0_u8; FakeKem::ENCAPSULATION_KEY_LEN];
        assert!(
            FakeKem::generate(&mut entropy, &mut decap, &mut encap).is_ok(),
            "generates"
        );
        let mut ciphertext = [0_u8; FakeKem::CIPHERTEXT_LEN];
        let mut shared_a = [0_u8; FakeKem::SHARED_SECRET_LEN];
        assert!(
            FakeKem::encapsulate(&encap, &mut entropy, &mut ciphertext, &mut shared_a).is_ok(),
            "encapsulates"
        );
        let mut shared_b = [0_u8; FakeKem::SHARED_SECRET_LEN];
        assert!(
            FakeKem::decapsulate(&decap, &ciphertext, &mut shared_b).is_ok(),
            "decapsulates"
        );
        assert_eq!(shared_a, shared_b, "shared secrets match");
    }

    #[test]
    fn fake_signature_verifies_and_rejects_tamper() {
        let mut entropy = CounterEntropy::new(3);
        let mut secret = [0_u8; FakeSignature::SECRET_KEY_LEN];
        let mut public = [0_u8; FakeSignature::PUBLIC_KEY_LEN];
        assert!(
            FakeSignature::generate(&mut entropy, &mut secret, &mut public).is_ok(),
            "generates"
        );
        let message = b"hybrid handshake transcript";
        let mut signature = [0_u8; FakeSignature::SIGNATURE_LEN];
        assert!(
            FakeSignature::sign(&secret, &message[..], &mut signature).is_ok(),
            "signs"
        );
        assert!(
            FakeSignature::verify(&public, &message[..], &signature).is_ok(),
            "verifies"
        );
        signature[0] ^= 1;
        assert!(
            FakeSignature::verify(&public, &message[..], &signature).is_err(),
            "tamper rejected"
        );
    }

    #[test]
    fn fake_hybrid_combines_both_inputs() {
        let classical = [0x11_u8; FakeHybrid::CLASSICAL_LEN];
        let post_quantum = [0x22_u8; FakeHybrid::POST_QUANTUM_LEN];
        let mut combined = [0_u8; FakeHybrid::COMBINED_LEN];
        assert!(
            FakeHybrid::combine(&classical, &post_quantum, &mut combined).is_ok(),
            "combines"
        );
        assert!(combined.iter().all(|byte| *byte == 0x33), "xor holds");
        combined[0] ^= 1;
        let mut recombined = [0_u8; FakeHybrid::COMBINED_LEN];
        assert!(
            FakeHybrid::combine(&classical, &post_quantum, &mut recombined).is_ok(),
            "recombines"
        );
        assert_ne!(combined, recombined, "single bit changes output");
    }
}
