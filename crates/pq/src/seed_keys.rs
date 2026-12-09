//! Seed-first ML-KEM-768 key pairs with an exportable 64-byte seed.

use crate::ml_kem::{DECAPSULATION_KEY_LEN, ENCAPSULATION_KEY_LEN, MlKem768};
use crate::zeroize::Zeroing;

/// An ML-KEM-768 key pair that retains its `d || z` seed.
pub struct SeedKeyPair {
    seed: Zeroing<[u8; 64]>,
    encapsulation: [u8; ENCAPSULATION_KEY_LEN],
    decapsulation: Zeroing<[u8; DECAPSULATION_KEY_LEN]>,
}

impl core::fmt::Debug for SeedKeyPair {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("SeedKeyPair([REDACTED])")
    }
}

impl SeedKeyPair {
    /// Derives a key pair from an explicit seed.
    #[must_use]
    pub fn from_seed(seed: [u8; 64]) -> Self {
        let pair = MlKem768::generate_from_seed(&seed);
        let mut encapsulation = [0_u8; ENCAPSULATION_KEY_LEN];
        encapsulation.copy_from_slice(pair.encapsulation.as_slice());
        Self {
            seed: Zeroing(seed),
            encapsulation,
            decapsulation: Zeroing(pair.decapsulation.as_slice()),
        }
    }

    /// Returns a copy of the seed.
    #[must_use]
    pub fn to_seed(&self) -> [u8; 64] {
        *self.seed
    }

    /// Borrows the encapsulation key bytes.
    #[must_use]
    pub const fn encapsulation(&self) -> &[u8; ENCAPSULATION_KEY_LEN] {
        &self.encapsulation
    }

    /// Borrows the decapsulation key bytes.
    #[must_use]
    pub fn decapsulation(&self) -> &[u8; DECAPSULATION_KEY_LEN] {
        &self.decapsulation
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seed_roundtrips_into_the_same_keys() {
        let seed = [5_u8; 64];
        let first = SeedKeyPair::from_seed(seed);
        let second = SeedKeyPair::from_seed(first.to_seed());
        assert_eq!(first.to_seed(), seed, "seed preserved");
        assert_eq!(first.encapsulation(), second.encapsulation(), "same public key");
        assert_eq!(first.decapsulation(), second.decapsulation(), "same secret key");
    }
}
