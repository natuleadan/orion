//! Constant-time scalar arithmetic modulo the Ed25519 group order `L`.
//!
//! `L = 2^252 + 27742317777372353535851937790883648493` (RFC 8032 §5.1).
//! Every operation uses fixed-iteration loops and mask-selected updates
//! with zero secret-dependent branches and zero `unsafe`.

use crate::zeroize::Zeroing;

/// Group order `L` in four little-endian 64-bit limbs.
const ORDER_L: [u64; 4] = [
    0x5812_631a_5cf5_d3ed,
    0x14de_f9de_a2f7_9cd6,
    0x0000_0000_0000_0000,
    0x1000_0000_0000_0000,
];

/// Returns `true` iff the 32-byte little-endian integer is strictly less than `L`.
#[must_use]
pub(crate) fn is_canonical(bytes: &[u8; 32]) -> bool {
    let limbs = load_u64x4(bytes);
    let mut borrow = 0_u64;
    for i in 0..4 {
        let (diff1, b1) = limbs[i].overflowing_sub(ORDER_L[i]);
        let (_, b2) = diff1.overflowing_sub(borrow);
        borrow = u64::from(b1) | u64::from(b2);
    }
    borrow == 1
}

/// Reduces a 64-byte little-endian integer modulo `L` in constant time.
#[must_use]
pub(crate) fn reduce_wide(bytes: &[u8; 64]) -> [u8; 32] {
    let mut acc = Zeroing([0_u64; 4]);
    let mut top = 0_u64;
    for bit_index in (0..512).rev() {
        let bit = u64::from((bytes[bit_index / 8] >> (bit_index % 8)) & 1);
        let next_top = acc[3] >> 63;
        acc[3] = (acc[3] << 1) | (acc[2] >> 63);
        acc[2] = (acc[2] << 1) | (acc[1] >> 63);
        acc[1] = (acc[1] << 1) | (acc[0] >> 63);
        acc[0] = (acc[0] << 1) | bit;
        top = (top << 1) | next_top;
        cond_sub_order(&mut acc, &mut top);
    }
    store_u64x4(&acc)
}

/// Computes `(a * b + c) mod L` in constant time for 32-byte little-endian operands.
#[must_use]
pub(crate) fn mul_add_mod_l(a: &[u8; 32], b: &[u8; 32], c: &[u8; 32]) -> [u8; 32] {
    let la = Zeroing(load_u64x4(a));
    let lb = Zeroing(load_u64x4(b));
    let lc = Zeroing(load_u64x4(c));
    let mut wide = Zeroing([0_u64; 8]);
    for i in 0..4 {
        let mut carry = 0_u128;
        for j in 0..4 {
            let prod = u128::from(la[i]) * u128::from(lb[j]) + u128::from(wide[i + j]) + carry;
            wide[i + j] = u64::try_from(prod & u128::from(u64::MAX)).unwrap_or(0);
            carry = prod >> 64;
        }
        wide[i + 4] = u64::try_from(carry).unwrap_or(0);
    }
    let mut carry = 0_u128;
    for i in 0..4 {
        let sum = u128::from(wide[i]) + u128::from(lc[i]) + carry;
        wide[i] = u64::try_from(sum & u128::from(u64::MAX)).unwrap_or(0);
        carry = sum >> 64;
    }
    for slot in wide.iter_mut().skip(4) {
        let sum = u128::from(*slot) + carry;
        *slot = u64::try_from(sum & u128::from(u64::MAX)).unwrap_or(0);
        carry = sum >> 64;
    }
    let mut wide_bytes = Zeroing([0_u8; 64]);
    for (i, limb) in wide.iter().enumerate() {
        wide_bytes[i * 8..(i + 1) * 8].copy_from_slice(&limb.to_le_bytes());
    }
    reduce_wide(&wide_bytes)
}

/// Subtracts `L` from `(top, acc)` when `(top, acc) >= L`, mask-selected.
fn cond_sub_order(acc: &mut [u64; 4], top: &mut u64) {
    let mut reduced = [0_u64; 4];
    let mut borrow = 0_u64;
    for i in 0..4 {
        let (d1, b1) = acc[i].overflowing_sub(ORDER_L[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        reduced[i] = d2;
        borrow = u64::from(b1) | u64::from(b2);
    }
    let (new_top, top_borrow) = top.overflowing_sub(borrow);
    let keep = u64::from(top_borrow).wrapping_sub(1);
    for i in 0..4 {
        acc[i] = (acc[i] & !keep) | (reduced[i] & keep);
    }
    *top = (*top & !keep) | (new_top & keep);
}

fn load_u64x4(bytes: &[u8; 32]) -> [u64; 4] {
    let mut out = [0_u64; 4];
    for (i, slot) in out.iter_mut().enumerate() {
        let mut buf = [0_u8; 8];
        buf.copy_from_slice(&bytes[i * 8..(i + 1) * 8]);
        *slot = u64::from_le_bytes(buf);
    }
    out
}

fn store_u64x4(limbs: &[u64; 4]) -> [u8; 32] {
    let mut out = [0_u8; 32];
    for (i, limb) in limbs.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&limb.to_le_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_boundary_around_group_order() {
        let order_bytes = store_u64x4(&ORDER_L);
        assert!(!is_canonical(&order_bytes), "L itself is not canonical");
        let mut l_minus_one = order_bytes;
        l_minus_one[0] = l_minus_one[0].wrapping_sub(1);
        assert!(is_canonical(&l_minus_one), "L - 1 is canonical");
        let mut l_plus_one = order_bytes;
        l_plus_one[0] = l_plus_one[0].wrapping_add(1);
        assert!(!is_canonical(&l_plus_one), "L + 1 is not canonical");
        assert!(is_canonical(&[0_u8; 32]), "zero is canonical");
        assert!(!is_canonical(&[0xff_u8; 32]), "all ones is not canonical");
    }

    #[test]
    fn reduce_wide_handles_exact_order_and_one() {
        let mut wide = [0_u8; 64];
        let order_bytes = store_u64x4(&ORDER_L);
        wide[..32].copy_from_slice(&order_bytes);
        assert_eq!(reduce_wide(&wide), [0_u8; 32], "L mod L == 0");
        wide[0] = wide[0].wrapping_add(1);
        let mut one = [0_u8; 32];
        one[0] = 1;
        assert_eq!(reduce_wide(&wide), one, "(L + 1) mod L == 1");
    }

    #[test]
    fn mul_add_mod_l_matches_small_arithmetic() {
        let mut a = [0_u8; 32];
        let mut b = [0_u8; 32];
        let mut c = [0_u8; 32];
        a[0] = 7;
        b[0] = 9;
        c[0] = 5;
        let mut expected = [0_u8; 32];
        expected[0] = 68;
        assert_eq!(mul_add_mod_l(&a, &b, &c), expected);
    }
}
