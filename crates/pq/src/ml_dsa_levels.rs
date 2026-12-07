//! ML-DSA-44 and ML-DSA-87 over the shared sovereign field and NTT.
//!
//! Both levels use the same FIPS 204 algorithms as ML-DSA-65; only the
//! dimensions, binomial widths, challenge size and hint bound change. The
//! specialized ML-DSA-65 path is left untouched so its ACVP vectors remain
//! pinned byte for byte.

use crate::dsa_generic::{
    MAX_CHALLENGE, MAX_HINT, MAX_K, MAX_L, bitlen, hint_pack, hint_unpack, pack, pack_high,
    pack_low, pack_response, pack_short, unpack_high, unpack_low, unpack_response, unpack_short,
};
use crate::dsa_ntt::Q;
use crate::dsa_poly::DsaPoly;

/// FIPS 204 parameters for one ML-DSA level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DsaParams {
    /// Matrix rows (`k`).
    pub k: usize,
    /// Matrix columns (`l`).
    pub l: usize,
    /// Secret coefficient bound (`eta`).
    pub eta: i32,
    /// Challenge Hamming weight (`tau`).
    pub tau: usize,
    /// Binary exponent of `gamma1`.
    pub gamma1_exp: u32,
    /// Divisor defining `gamma2 = (q - 1) / divisor`.
    pub gamma2_div: i32,
    /// Maximum number of set hint bits (`omega`).
    pub omega: usize,
    /// Classical collision strength (`lambda`).
    pub lambda: usize,
}

/// ML-DSA-44 parameters (FIPS 204 table 1).
pub const ML_DSA_44: DsaParams = DsaParams { k: 4, l: 4, eta: 2, tau: 39, gamma1_exp: 17, gamma2_div: 88, omega: 80, lambda: 128 };
/// ML-DSA-87 parameters (FIPS 204 table 1).
pub const ML_DSA_87: DsaParams = DsaParams { k: 8, l: 7, eta: 2, tau: 60, gamma1_exp: 19, gamma2_div: 32, omega: 75, lambda: 256 };

impl DsaParams {
    /// Mask radius `gamma1`.
    #[must_use]
    pub const fn gamma1(self) -> i32 {
        1 << self.gamma1_exp
    }

    /// Rounding radius `gamma2`.
    #[must_use]
    pub const fn gamma2(self) -> i32 {
        (Q - 1) / self.gamma2_div
    }

    /// Rounding modulus `alpha`.
    #[must_use]
    pub const fn alpha(self) -> i32 {
        2 * self.gamma2()
    }

    /// Number of rounding classes.
    #[must_use]
    pub const fn classes(self) -> i32 {
        self.gamma2_div / 2
    }

    /// Secret bound product `beta = tau * eta`.
    #[must_use]
    pub fn beta(self) -> i32 {
        i32::try_from(self.tau).unwrap_or(0) * self.eta
    }

    /// Response bit width.
    #[must_use]
    pub const fn response_bits(self) -> u32 {
        1 + self.gamma1_exp
    }

    /// Compressed challenge length.
    #[must_use]
    pub const fn challenge_len(self) -> usize {
        self.lambda / 4
    }

    /// Verification key length.
    #[must_use]
    pub const fn pk_len(self) -> usize {
        32 + 32 * self.k * 10
    }

    /// Signing key length.
    #[expect(clippy::as_conversions, reason = "const length computation cannot call TryFrom")]
    #[must_use]
    pub const fn sk_len(self) -> usize {
        128 + 32 * ((self.l + self.k) * bitlen(2 * self.eta) as usize + self.k * 13)
    }

    /// Signature length.
    #[expect(clippy::as_conversions, reason = "const length computation cannot call TryFrom")]
    #[must_use]
    pub const fn sig_len(self) -> usize {
        self.challenge_len() + self.l * 32 * self.response_bits() as usize + self.omega + self.k
    }
}

/// Decoded signing-key components.
pub(crate) type DecodedSk = (
    [u8; 32],
    [u8; 32],
    [u8; 64],
    [DsaPoly; MAX_L],
    [DsaPoly; MAX_K],
    [DsaPoly; MAX_K],
);

/// Decoded signature components.
pub(crate) type DecodedSig = ([u8; MAX_CHALLENGE], [DsaPoly; MAX_L], [[u8; 256]; MAX_K]);

/// Encodes a verification key (FIPS 204 algorithm 22).
pub(crate) fn pk_encode(params: DsaParams, rho: &[u8; 32], high: &[DsaPoly; MAX_K], out: &mut [u8]) {
    out[..32].copy_from_slice(rho);
    for index in 0..params.k {
        pack_high(high[index].as_array(), &mut out[32 + index * 320..32 + (index + 1) * 320]);
    }
}

/// Decodes a verification key (FIPS 204 algorithm 23).
pub(crate) fn pk_decode(params: DsaParams, bytes: &[u8]) -> ([u8; 32], [DsaPoly; MAX_K]) {
    let mut rho = [0_u8; 32];
    rho.copy_from_slice(&bytes[..32]);
    let mut high = [DsaPoly::zero(); MAX_K];
    for (index, slot) in high.iter_mut().enumerate().take(params.k) {
        let start = 32 + index * 320;
        *slot = DsaPoly::from_coefficients(unpack_high(&bytes[start..start + 320]));
    }
    (rho, high)
}

/// Encodes a signing key (FIPS 204 algorithm 24).
#[expect(clippy::too_many_arguments, reason = "FIPS 204 signing-key layout has eight fields")]
pub(crate) fn sk_encode(
    params: DsaParams,
    rho: &[u8; 32],
    private_seed: &[u8; 32],
    key_hash: &[u8; 64],
    first: &[DsaPoly; MAX_L],
    second: &[DsaPoly; MAX_K],
    low: &[DsaPoly; MAX_K],
    out: &mut [u8],
) {
    out[..32].copy_from_slice(rho);
    out[32..64].copy_from_slice(private_seed);
    out[64..128].copy_from_slice(key_hash);
    let short_bits = usize::try_from(bitlen(2 * params.eta)).unwrap_or(0);
    let short_bytes = 32 * short_bits;
    let mut at = 128;
    for poly in first.iter().take(params.l) {
        pack_short(poly.as_array(), params.eta, &mut out[at..at + short_bytes]);
        at += short_bytes;
    }
    for poly in second.iter().take(params.k) {
        pack_short(poly.as_array(), params.eta, &mut out[at..at + short_bytes]);
        at += short_bytes;
    }
    for poly in low.iter().take(params.k) {
        pack_low(poly.as_array(), &mut out[at..at + 416]);
        at += 416;
    }
}

/// Decodes a signing key (FIPS 204 algorithm 25).
pub(crate) fn sk_decode(
    params: DsaParams,
    bytes: &[u8],
) -> DecodedSk {
    let mut rho = [0_u8; 32];
    rho.copy_from_slice(&bytes[..32]);
    let mut private_seed = [0_u8; 32];
    private_seed.copy_from_slice(&bytes[32..64]);
    let mut key_hash = [0_u8; 64];
    key_hash.copy_from_slice(&bytes[64..128]);
    let short_bits = usize::try_from(bitlen(2 * params.eta)).unwrap_or(0);
    let short_bytes = 32 * short_bits;
    let mut first = [DsaPoly::zero(); MAX_L];
    let mut second = [DsaPoly::zero(); MAX_K];
    let mut low = [DsaPoly::zero(); MAX_K];
    let mut at = 128;
    for slot in first.iter_mut().take(params.l) {
        *slot = DsaPoly::from_coefficients(unpack_short(&bytes[at..at + short_bytes], params.eta));
        at += short_bytes;
    }
    for slot in second.iter_mut().take(params.k) {
        *slot = DsaPoly::from_coefficients(unpack_short(&bytes[at..at + short_bytes], params.eta));
        at += short_bytes;
    }
    for slot in low.iter_mut().take(params.k) {
        *slot = DsaPoly::from_coefficients(unpack_low(&bytes[at..at + 416]));
        at += 416;
    }
    (rho, private_seed, key_hash, first, second, low)
}

/// Encodes a signature (FIPS 204 algorithm 26).
pub(crate) fn sig_encode(
    params: DsaParams,
    challenge: &[u8],
    response: &[DsaPoly; MAX_L],
    hint: &[[u8; 256]; MAX_K],
    out: &mut [u8],
) {
    let challenge_len = params.challenge_len();
    let response_bytes = 32 * usize::try_from(params.response_bits()).unwrap_or(0);
    out[..challenge_len].copy_from_slice(&challenge[..challenge_len]);
    let mut at = challenge_len;
    for poly in response.iter().take(params.l) {
        pack_response(
            poly.as_array(),
            params.gamma1(),
            params.response_bits(),
            &mut out[at..at + response_bytes],
        );
        at += response_bytes;
    }
    hint_pack(hint, params.k, params.omega, &mut out[at..]);
}

/// Decodes a signature, rejecting malformed hints (FIPS 204 algorithm 27).
pub(crate) fn sig_decode(
    params: DsaParams,
    bytes: &[u8],
) -> Option<DecodedSig> {
    let challenge_len = params.challenge_len();
    let response_bytes = 32 * usize::try_from(params.response_bits()).unwrap_or(0);
    let mut challenge = [0_u8; MAX_CHALLENGE];
    challenge[..challenge_len].copy_from_slice(&bytes[..challenge_len]);
    let mut response = [DsaPoly::zero(); MAX_L];
    let mut at = challenge_len;
    for slot in response.iter_mut().take(params.l) {
        *slot = DsaPoly::from_coefficients(unpack_response(
            &bytes[at..at + response_bytes],
            params.gamma1(),
            params.response_bits(),
        ));
        at += response_bytes;
    }
    let mut hint_bytes = [0_u8; MAX_HINT];
    hint_bytes[..params.omega + params.k].copy_from_slice(&bytes[at..at + params.omega + params.k]);
    let hint = hint_unpack(&hint_bytes, params.k, params.omega)?;
    Some((challenge, response, hint))
}

/// Encodes the commitment vector for hashing (FIPS 204 algorithm 28).
pub(crate) fn w1_encode(params: DsaParams, high: &[DsaPoly; MAX_K], out: &mut [u8]) {
    let bound = params.gamma2_div / 2 - 1;
    let bits = bitlen(bound);
    let bytes_per_poly = 32 * usize::try_from(bits).unwrap_or(0);
    for index in 0..params.k {
        pack(high[index].as_array(), bits, &mut out[index * bytes_per_poly..(index + 1) * bytes_per_poly]);
    }
}
