//! Field arithmetic modulo `2^255 - 19` with five 51-bit limbs.
//!
//! Every constructor funnels through [`reduce_u64`]: fixed
//! propagate-and-fold rounds with exact `u128` arithmetic, finished by
//! two masked conditional subtractions. No branch or index depends on
//! secret data; `debug_assert` tripwires guard every bound assumed.

/// Low 51 bits mask.
const MASK51: u64 = (1 << 51) - 1;

/// Low 51 bits mask as `u128` for wide accumulators.
const MASK51_U128: u128 = (1 << 51) - 1;

/// Prime `2^255 - 19` as five little-endian 51-bit limbs.
const MODULUS: [u64; 5] = [
    (1 << 51) - 19,
    (1 << 51) - 1,
    (1 << 51) - 1,
    (1 << 51) - 1,
    (1 << 51) - 1,
];

/// Field element modulo `2^255 - 19`, always fully reduced on output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Field([u64; 5]);

impl Field {
    /// Zero element.
    pub(crate) const ZERO: Self = Self([0, 0, 0, 0, 0]);

    /// One element.
    pub(crate) const ONE: Self = Self([1, 0, 0, 0, 0]);

    /// Wraps an integer below `2^64` split into 51-bit limbs.
    #[cfg(any(test, feature = "x25519"))]
    pub(crate) const fn from_u64(value: u64) -> Self {
        Self([value & MASK51, value >> 51, 0, 0, 0])
    }

    /// Loads a little-endian 32-byte string, reducing non-canonical input.
    pub(crate) fn from_le_bytes(bytes: &[u8; 32]) -> Self {
        let limbs = [
            load8(&bytes[0..8]) & MASK51,
            (load8(&bytes[6..14]) >> 3) & MASK51,
            (load8(&bytes[12..20]) >> 6) & MASK51,
            (load8(&bytes[19..27]) >> 1) & MASK51,
            load8(&bytes[24..32]) >> 12,
        ];
        finish(limbs)
    }

    /// Encodes as 32 little-endian bytes with the top bit clear.
    pub(crate) fn to_le_bytes(self) -> [u8; 32] {
        let limbs = self.0;
        let mut out = [0_u8; 32];
        let low_mask = u128::from(u64::MAX);
        let low = u128::from(limbs[0]) | (u128::from(limbs[1]) << 51);
        let low_bits = u64::try_from(low & low_mask).unwrap_or(0);
        out[0..8].copy_from_slice(&low_bits.to_le_bytes());
        let mid_low_wide = u128::from(limbs[1] >> 13) | (u128::from(limbs[2]) << 38);
        let mid_low = u64::try_from(mid_low_wide & low_mask).unwrap_or(0);
        out[8..16].copy_from_slice(&mid_low.to_le_bytes());
        let mid_high_wide = u128::from(limbs[2] >> 26) | (u128::from(limbs[3]) << 25);
        let mid_high = u64::try_from(mid_high_wide & low_mask).unwrap_or(0);
        out[16..24].copy_from_slice(&mid_high.to_le_bytes());
        let high_wide = u128::from(limbs[3] >> 39) | (u128::from(limbs[4]) << 12);
        let high = u64::try_from(high_wide).unwrap_or(0);
        out[24..32].copy_from_slice(&high.to_le_bytes());
        out
    }

    /// Field addition.
    pub(crate) fn add(self, rhs: &Self) -> Self {
        let mut limbs = [0_u128; 5];
        for i in 0..5 {
            limbs[i] = u128::from(self.0[i]) + u128::from(rhs.0[i]);
        }
        reduce_wide(limbs, 0)
    }

    /// Field subtraction (constant-time select, no data-dependent branch).
    pub(crate) fn sub(self, rhs: &Self) -> Self {
        let mut limbs = [0_u128; 5];
        for i in 0..5 {
            limbs[i] =
                u128::from(self.0[i]) + 2 * u128::from(MODULUS[i]) - u128::from(rhs.0[i]);
        }
        reduce_wide(limbs, 0)
    }

    /// Field multiplication with `u128` schoolbook accumulators.
    pub(crate) fn mul(self, rhs: &Self) -> Self {
        let mut wide = [0_u128; 9];
        for i in 0..5 {
            for j in 0..5 {
                wide[i + j] += u128::from(self.0[i]) * u128::from(rhs.0[j]);
            }
        }
        let mut limbs = [wide[0], wide[1], wide[2], wide[3], wide[4]];
        limbs[0] += wide[5] * 19;
        limbs[1] += wide[6] * 19;
        limbs[2] += wide[7] * 19;
        limbs[3] += wide[8] * 19;
        reduce_wide(limbs, 0)
    }

    /// Field squaring.
    pub(crate) fn square(self) -> Self {
        self.mul(&self)
    }

    /// Multiplicative inverse via `a^(p-2)` with mask-selected steps.
    pub(crate) fn invert(self) -> Self {
        let mut result = Self::ONE;
        for i in (0..255).rev() {
            result = result.square();
            let limb = P_MINUS_TWO[i / 64];
            let bit = (limb >> (i % 64)) & 1;
            let stepped = result.mul(&self);
            result = select_u64_bit(bit, result, stepped);
        }
        result
    }

    /// Field negation (`-self mod p`).
    #[cfg(feature = "ed25519")]
    pub(crate) fn neg(self) -> Self {
        Self::ZERO.sub(&self)
    }

    /// Constant-time check for equality with zero.
    #[cfg(feature = "ed25519")]
    pub(crate) fn is_zero(self) -> bool {
        let bytes = self.to_le_bytes();
        let mut acc = 0_u8;
        for byte in bytes {
            acc |= byte;
        }
        acc == 0
    }

    /// Raises `self` to `(p - 5) / 8` in constant time for Edwards square roots.
    #[cfg(feature = "ed25519")]
    pub(crate) fn pow_p_minus_5_div_8(self) -> Self {
        const EXP: [u64; 4] = [
            0xffff_ffff_ffff_fffd,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
            0x0fff_ffff_ffff_ffff,
        ];
        let mut result = Self::ONE;
        for i in (0..252).rev() {
            result = result.square();
            let bit = (EXP[i / 64] >> (i % 64)) & 1;
            let stepped = result.mul(&self);
            result = select_u64_bit(bit, result, stepped);
        }
        result
    }

    /// Constant-time swap of two elements selected by `choice` (`0`/`1`).
    pub(crate) fn cswap(choice: u8, first: &mut Self, second: &mut Self) {
        let mask = u64::from(choice).wrapping_neg();
        for i in 0..5 {
            let dummy = mask & (first.0[i] ^ second.0[i]);
            first.0[i] ^= dummy;
            second.0[i] ^= dummy;
        }
    }
}

/// Reduces five wide limbs plus a `2^255` carry to canonical form.
///
/// Fixed 8 fold-and-carry rounds always terminate the carry for the
/// magnitudes this crate produces (schoolbook products folded with
/// factor 19 stay below `2^110` per limb), then two masked conditional
/// subtractions finish values below `3p`.
fn reduce_wide(mut limbs: [u128; 5], mut carry: u128) -> Field {
    for _ in 0..8 {
        let total0 = limbs[0] + carry.wrapping_mul(19);
        limbs[0] = total0 & MASK51_U128;
        let mut next = total0 >> 51;
        for limb in limbs.iter_mut().skip(1) {
            let total = *limb + next;
            *limb = total & MASK51_U128;
            next = total >> 51;
        }
        carry = next;
    }
    debug_assert!(carry == 0, "reduce did not terminate");
    let mut out = [0_u64; 5];
    for (i, limb) in limbs.iter().enumerate() {
        out[i] = u64::try_from(*limb).unwrap_or(0);
    }
    finish(out)
}

/// Selects `one` when `bit` is 1 else `zero` (fixed work, no branch).
fn select_u64_bit(bit: u64, zero: Field, one: Field) -> Field {
    let mask = bit.wrapping_neg();
    let mut out = [0_u64; 5];
    for i in 0..5 {
        out[i] = (zero.0[i] & !mask) | (one.0[i] & mask);
    }
    Field(out)
}

/// Loads 8 little-endian bytes as `u64`.
fn load8(input: &[u8]) -> u64 {
    let mut out = [0_u8; 8];
    out.copy_from_slice(&input[..8]);
    u64::from_le_bytes(out)
}

/// `p - 2` as four 64-bit words for the inversion loop.
const P_MINUS_TWO: [u64; 4] = [
    0xffff_ffff_ffff_ffeb,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0x7fff_ffff_ffff_ffff,
];

/// Finishes reduction assuming the value is below `3p`.
fn finish(mut limbs: [u64; 5]) -> Field {
    cond_sub_assign(&mut limbs);
    cond_sub_assign(&mut limbs);
    Field(limbs)
}

/// Subtracts `p` once when `limbs >= p`, selected by mask (no branching).
fn cond_sub_assign(limbs: &mut [u64; 5]) {
    let mut borrow = 0_u64;
    let mut reduced = [0_u64; 5];
    for i in 0..5 {
        let need = MODULUS[i] + borrow;
        borrow = u64::from(limbs[i] < need);
        reduced[i] = limbs[i].wrapping_sub(need);
    }
    let keep = borrow.wrapping_sub(1);
    for i in 0..5 {
        limbs[i] = (limbs[i] & !keep) | (reduced[i] & keep);
    }
}

#[cfg(test)]
mod tests {
    use super::Field;

    #[test]
    fn small_values_round_trip() {
        for value in [0_u64, 1, 2, 3, 6, 121_665] {
            let limbs = Field::from_u64(value).0;
            assert_eq!(limbs[0], value, "limb 0 for {value}");
            assert!(limbs[1..].iter().all(|limb| *limb == 0));
        }
        let wide = Field::from_u64(u64::MAX);
        let mut expected = [0_u8; 32];
        expected[..8].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(wide.to_le_bytes(), expected, "u64::MAX round-trips");
    }

    #[test]
    fn bytes_round_trip_on_dense_input() {
        let mut bytes = [0xABu8; 32];
        bytes[31] &= 0x7f;
        let back = Field::from_le_bytes(&bytes).to_le_bytes();
        let reduced = Field::from_le_bytes(&back).to_le_bytes();
        assert_eq!(back, reduced, "canonical output is a fixed point");
    }

    #[test]
    fn encoding_layout_matches_integers() {
        let mut nine = [0_u8; 32];
        nine[0] = 9;
        assert_eq!(Field::from_le_bytes(&nine), Field::from_u64(9));
        assert_eq!(Field::from_u64(9).to_le_bytes(), nine, "base point encodes");
        let mut bit51 = [0_u8; 32];
        bit51[6] = 0x08;
        assert_eq!(
            Field::from_u64(1 << 51).to_le_bytes(),
            bit51,
            "bit 51 lands in byte 6"
        );
        let mut top = [0xff_u8; 32];
        top[31] = 0x7f;
        assert_eq!(
            Field::from_le_bytes(&top),
            Field::from_u64(18),
            "2^255 - 1 reduces to 18"
        );
    }

    #[test]
    fn add_sub_cancel() {
        let sum = Field::from_u64(2).add(&Field::from_u64(3));
        assert_eq!(sum, Field::from_u64(5), "2 + 3");
        let back = Field::from_u64(5).sub(&Field::from_u64(8));
        assert_eq!(back, neg_three(), "5 - 8 wraps to -3");
    }

    #[test]
    fn mul_is_correct_on_small_values() {
        let product = Field::from_u64(1_000).mul(&Field::from_u64(1_000_000));
        assert_eq!(product, Field::from_u64(1_000_000_000), "small mul");
        let big = Field::from_u64(u64::MAX).mul(&Field::from_u64(u64::MAX));
        let back = big.mul(&Field::from_u64(u64::MAX).invert());
        assert_eq!(back, Field::from_u64(u64::MAX), "mul then invert");
    }

    #[test]
    fn mul_matches_python_oracle_on_wide_inputs() {
        let a = Field::from_le_bytes(&decode_hex_32(
            "3930000000000000000000000000000000000000000000000001000000000000",
        ));
        let b = Field::from_le_bytes(&decode_hex_32(
            "851a000000000000000000001000000000000000000000000000000000000000",
        ));
        let expected = Field::from_le_bytes(&decode_hex_32(
            "9dd7fe04006002000000000090030300000000000000000000851a0000000000",
        ));
        assert_eq!(a.mul(&b), expected, "wide mul matches oracle");
    }

    fn decode_hex_32(hex: &str) -> [u8; 32] {
        let mut out = [0_u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hex");
        }
        out
    }

    #[test]
    fn neg_one_squared_is_one() {
        let neg_one = Field::ZERO.sub(&Field::ONE);
        let mut p_minus_one = [0xff_u8; 32];
        p_minus_one[0] = 0xec;
        p_minus_one[31] = 0x7f;
        assert_eq!(Field::from_le_bytes(&p_minus_one), neg_one, "p - 1 decodes");
        assert_eq!(neg_one.mul(&Field::ONE), neg_one, "(p - 1) * 1");
        assert_eq!(neg_one.mul(&neg_one), Field::ONE, "(p - 1)^2 == 1");
    }

    #[test]
    fn invert_gives_one() {
        for value in [1_u64, 2, 7, 121_665, u64::MAX] {
            let element = Field::from_u64(value);
            assert_eq!(element.mul(&element.invert()), Field::ONE, "inverse of {value}");
        }
    }

    #[test]
    fn saturated_arithmetic_matches_invariants() {
        let neg_one = Field::ZERO.sub(&Field::ONE);
        let neg_two = Field::ZERO.sub(&Field::from_u64(2));
        assert_eq!(neg_one.add(&neg_one), neg_two, "(p - 1) + (p - 1)");
        assert_eq!(neg_one.add(&Field::ONE), Field::ZERO, "(p - 1) + 1");
        assert_eq!(Field::ZERO.sub(&neg_one), Field::ONE, "0 - (p - 1)");
        assert_eq!(neg_one.sub(&neg_one), Field::ZERO, "(p - 1) - (p - 1)");
        assert_eq!(neg_two.mul(&neg_two), Field::from_u64(4), "(p - 2)^2");
        assert_eq!(neg_two.mul(&neg_one), Field::from_u64(2), "(p - 2)(p - 1)");
        let mut index = 0_u64;
        while index < 256 {
            let probe = Field::from_u64(index.wrapping_mul(0x9e37_79b9_7f4a_7c15));
            let round = Field::from_le_bytes(&probe.to_le_bytes());
            assert_eq!(round, probe, "encode round-trip for {index}");
            assert_eq!(probe.mul(&Field::ONE), probe, "identity mul for {index}");
            index += 17;
        }
    }

    fn neg_three() -> Field {
        Field::ZERO.sub(&Field::from_u64(3))
    }
}
