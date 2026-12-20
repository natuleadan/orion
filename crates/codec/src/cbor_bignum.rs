//! CBOR bignum (tags 2/3) magnitude conversions.

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum BignumSign {
    Positive,
    Negative,
}

/// Renders a CBOR bignum magnitude (big-endian bytes) as a decimal string,
/// negated-plus-one for tag 3 (value is `-1 - n`).
pub(super) fn bignum_to_decimal(magnitude: &[u8], sign: BignumSign) -> String {
    let negative = sign == BignumSign::Negative;
    let mut limbs: Vec<u32> = vec![0];
    for &byte in magnitude {
        let mut carry = u64::from(byte);
        for limb in &mut limbs {
            let cur = u64::from(*limb) * 256 + carry;
            *limb = u32::try_from(cur % 1_000_000_000).unwrap_or(u32::MAX);
            carry = cur / 1_000_000_000;
        }
        while carry > 0 {
            limbs.push(u32::try_from(carry % 1_000_000_000).unwrap_or(u32::MAX));
            carry /= 1_000_000_000;
        }
    }
    if negative {
        // Increment magnitude limbs by one before rendering with '-'.
        let mut carry = 1_u64;
        for limb in &mut limbs {
            let cur = u64::from(*limb) + carry;
            *limb = u32::try_from(cur % 1_000_000_000).unwrap_or(u32::MAX);
            carry = cur / 1_000_000_000;
            if carry == 0 {
                break;
            }
        }
        if carry > 0 {
            limbs.push(1);
        }
    }
    let mut rendered = String::new();
    if negative {
        rendered.push('-');
    }
    for (i, limb) in limbs.iter().rev().enumerate() {
        if i == 0 {
            rendered.push_str(&limb.to_string());
        } else {
            use core::fmt::Write as _;
            let _written = write!(rendered, "{limb:09}");
        }
    }
    rendered
}

/// Converts a non-negative decimal string to big-endian magnitude bytes.
pub(super) fn decimal_to_bytes(digits: &str) -> Vec<u8> {
    let mut bytes: Vec<u8> = vec![0];
    for ch in digits.chars() {
        let byte = u8::try_from(ch).unwrap_or(0);
        let digit = u32::from(byte).saturating_sub(u32::from(b'0'));
        let mut carry = digit;
        for byte in bytes.iter_mut().rev() {
            let cur = u32::from(*byte) * 10 + carry;
            *byte = u8::try_from(cur % 256).unwrap_or(0);
            carry = cur / 256;
        }
        while carry > 0 {
            bytes.insert(0, u8::try_from(carry % 256).unwrap_or(0));
            carry /= 256;
        }
    }
    while bytes.len() > 1 && bytes.first() == Some(&0) {
        bytes.remove(0);
    }
    bytes
}
