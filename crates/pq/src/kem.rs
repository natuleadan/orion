//! ML-KEM parameters from FIPS 203.
//!
//! This module pins the standard Table 1 and Table 2 values (degree,
//! modulus, and per-level `(k, eta1, eta2, du, dv)` plus derived byte
//! lengths).
//! Key generation draws both `s` and `e` with `eta1`; encryption draws
//! `y` with `eta1` and `e1`/`e2` with `eta2`.
//! Anything disagreeing with these numbers disagrees with FIPS 203.
//!
//! # Examples
//!
//! ```
//! use orion_pq::kem::{MlKem512, MlKem768, MlKemParams};
//!
//! assert_eq!(MlKem768::K, 3, "FIPS 203 section 7");
//! assert!(MlKem512::CIPHERTEXT_LEN < MlKem768::CIPHERTEXT_LEN, "levels grow");
//! ```

/// Shared ML-KEM constants (FIPS 203 section 2).
pub mod params {
    /// Polynomial degree (`n`).
    pub const DEGREE: usize = 256;
    /// Field modulus (`q`).
    pub const MODULUS: u16 = 3329;
}

/// ML-KEM-512 parameter set (FIPS 203 Table 2, `k = 2`).
#[derive(Debug, Clone, Copy)]
pub struct MlKem512;

/// ML-KEM-768 parameter set (FIPS 203 Table 2, `k = 3`).
#[derive(Debug, Clone, Copy)]
pub struct MlKem768;

/// ML-KEM-1024 parameter set (FIPS 203 Table 2, `k = 4`).
#[derive(Debug, Clone, Copy)]
pub struct MlKem1024;

/// Per-level shape shared by all three parameter sets.
pub trait MlKemParams {
    /// Rank (`k`).
    const K: usize;
    /// Binomial parameter for the secret (`eta1`).
    const ETA1: usize;
    /// Binomial parameter for the error (`eta2`).
    const ETA2: usize;
    /// Compressed `u` bits (`du`).
    const DU: u32;
    /// Compressed `v` bits (`dv`).
    const DV: u32;
    /// Encapsulation key length in bytes.
    const ENCAPSULATION_KEY_LEN: usize;
    /// Decapsulation key length in bytes.
    const DECAPSULATION_KEY_LEN: usize;
    /// Ciphertext length in bytes.
    const CIPHERTEXT_LEN: usize;
    /// Shared secret length in bytes.
    const SHARED_SECRET_LEN: usize;
    /// Bytes per 12-bit polynomial.
    const T_BYTES: usize = 384;
    /// Bytes per compressed-`u` polynomial.
    const U_BYTES: usize;
    /// Bytes per compressed-`v` polynomial.
    const V_BYTES: usize;
    /// Length of the 12-bit public prefix.
    const PUBLIC_PREFIX: usize;
    /// Length of the 12-bit secret prefix.
    const SECRET_PREFIX: usize;
    /// Byte offset of the compressed `v` part in a ciphertext.
    const CT_V_OFFSET: usize;
}

impl MlKemParams for MlKem512 {
    const K: usize = 2;
    const ETA1: usize = 3;
    const ETA2: usize = 2;
    const DU: u32 = 10;
    const DV: u32 = 4;
    const ENCAPSULATION_KEY_LEN: usize = 800;
    const DECAPSULATION_KEY_LEN: usize = 1632;
    const CIPHERTEXT_LEN: usize = 768;
    const SHARED_SECRET_LEN: usize = 32;
    const U_BYTES: usize = 320;
    const V_BYTES: usize = 128;
    const PUBLIC_PREFIX: usize = 768;
    const SECRET_PREFIX: usize = 768;
    const CT_V_OFFSET: usize = 640;
}

impl MlKemParams for MlKem768 {
    const K: usize = 3;
    const ETA1: usize = 2;
    const ETA2: usize = 2;
    const DU: u32 = 10;
    const DV: u32 = 4;
    const ENCAPSULATION_KEY_LEN: usize = 1184;
    const DECAPSULATION_KEY_LEN: usize = 2400;
    const CIPHERTEXT_LEN: usize = 1088;
    const SHARED_SECRET_LEN: usize = 32;
    const U_BYTES: usize = 320;
    const V_BYTES: usize = 128;
    const PUBLIC_PREFIX: usize = 1152;
    const SECRET_PREFIX: usize = 1152;
    const CT_V_OFFSET: usize = 960;
}

impl MlKemParams for MlKem1024 {
    const K: usize = 4;
    const ETA1: usize = 2;
    const ETA2: usize = 2;
    const DU: u32 = 11;
    const DV: u32 = 5;
    const ENCAPSULATION_KEY_LEN: usize = 1568;
    const DECAPSULATION_KEY_LEN: usize = 3168;
    const CIPHERTEXT_LEN: usize = 1568;
    const SHARED_SECRET_LEN: usize = 32;
    const U_BYTES: usize = 352;
    const V_BYTES: usize = 160;
    const PUBLIC_PREFIX: usize = 1536;
    const SECRET_PREFIX: usize = 1536;
    const CT_V_OFFSET: usize = 1408;
}

#[cfg(test)]
mod tests {
    use super::{MlKem1024, MlKem512, MlKem768, MlKemParams, params};

    #[test]
    fn shared_constants_match_fips_203() {
        assert_eq!(params::DEGREE, 256, "n");
        assert_eq!(params::MODULUS, 3329, "q");
    }

    #[test]
    fn level_shapes_match_fips_203_table_2() {
        assert_eq!(MlKem512::K, 2, "512 k");
        assert_eq!(MlKem768::K, 3, "768 k");
        assert_eq!(MlKem1024::K, 4, "1024 k");
        assert_eq!(MlKem512::ETA1, 3, "512 eta1");
        assert_eq!(MlKem512::ETA2, 2, "512 eta2");
        assert_eq!(MlKem768::ETA1, 2, "768 eta1");
        assert_eq!(MlKem768::ETA2, 2, "768 eta2");
        assert_eq!(MlKem1024::ETA2, 2, "1024 eta2");
        assert_eq!(MlKem768::DU, 10, "768 du");
        assert_eq!(MlKem1024::DV, 5, "1024 dv");
    }

    #[test]
    fn byte_lengths_match_fips_203_table_2() {
        assert_eq!(MlKem768::ENCAPSULATION_KEY_LEN, 1184, "768 ek");
        assert_eq!(MlKem768::DECAPSULATION_KEY_LEN, 2400, "768 dk");
        assert_eq!(MlKem768::CIPHERTEXT_LEN, 1088, "768 ct");
        assert_eq!(MlKem768::SHARED_SECRET_LEN, 32, "ss");
        assert_eq!(MlKem512::CIPHERTEXT_LEN, 768, "512 ct");
        assert_eq!(MlKem1024::CIPHERTEXT_LEN, 1568, "1024 ct");
    }
}
