//! X25519 key agreement (RFC 7748, section 5).
//!
//! Montgomery ladder with fixed operation sequence and mask-selected
//! conditional swaps, so scalar bits never drive branches or indices.

use orion_crypto::SecretBytes;

use crate::error::PqError;
use crate::field::Field;

/// Length of X25519 scalars, public keys, and shared secrets in bytes.
pub const X25519_KEY_LEN: usize = 32;

/// X25519 base point (`u = 9`) encoding.
const BASE_POINT: [u8; 32] = [
    9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

/// `(A - 2) / 4` for Curve25519 (`A = 486662`).
const A24: Field = Field::from_u64(121_665);

/// Secret scalar clamped on construction (RFC 7748, section 5).
#[derive(Debug)]
pub struct X25519SecretKey(SecretBytes<32>);

/// Public `u`-coordinate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct X25519PublicKey([u8; 32]);

impl X25519SecretKey {
    /// Wraps 32 raw bytes, clamping the scalar on use.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(SecretBytes::new(bytes))
    }

    /// Wraps a 32-byte slice.
    ///
    /// # Errors
    ///
    /// Returns [`PqError::InvalidLength`] when the slice is not 32 bytes.
    pub fn from_slice(slice: &[u8]) -> Result<Self, PqError> {
        if slice.len() != X25519_KEY_LEN {
            return Err(PqError::InvalidLength);
        }
        let mut bytes = [0_u8; 32];
        bytes.copy_from_slice(slice);
        Ok(Self::from_bytes(bytes))
    }

    /// Derives the public key (`X25519(secret, 9)`).
    #[must_use]
    pub fn public_key(&self) -> X25519PublicKey {
        self.operate(&BASE_POINT)
    }

    /// Agrees a shared secret with a peer public key, fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`PqError::AllZeroSharedSecret`] on small-order input.
    pub fn agree(&self, peer: &X25519PublicKey) -> Result<[u8; 32], PqError> {
        let shared = self.operate(&peer.0);
        let mut acc = 0_u8;
        for byte in shared.0 {
            acc |= byte;
        }
        if acc == 0 {
            return Err(PqError::AllZeroSharedSecret);
        }
        Ok(shared.0)
    }

    /// Runs the Montgomery ladder without the small-order check.
    ///
    /// Decapsulation paths that must never fail use this primitive and
    /// derive an implicit-rejection secret when the result is all zero.
    #[cfg(feature = "xwing")]
    #[must_use]
    pub(crate) fn agree_raw(&self, peer: &X25519PublicKey) -> [u8; 32] {
        self.operate(&peer.0).0
    }

    /// Runs the Montgomery ladder with the clamped secret scalar.
    fn operate(&self, u: &[u8; 32]) -> X25519PublicKey {
        let scalar = self.clamped_scalar();
        X25519PublicKey::from_field(&ladder(&scalar, &decode_u_coordinate(u)))
    }

    /// Returns the RFC 7748 clamped scalar bytes.
    fn clamped_scalar(&self) -> [u8; 32] {
        let mut scalar = [0_u8; 32];
        self.0.copy_into(&mut scalar);
        scalar[0] &= 0xf8;
        scalar[31] &= 0x7f;
        scalar[31] |= 0x40;
        scalar
    }
}

impl X25519PublicKey {
    /// Wraps 32 raw bytes (any 32 bytes are a valid `u`-coordinate).
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the raw encoding.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Encodes a field element, clearing the unused top bit.
    fn from_field(value: &Field) -> Self {
        let mut out = value.to_le_bytes();
        out[31] &= 0x7f;
        Self(out)
    }
}

/// Decodes a `u`-coordinate, masking the sign bit per RFC 7748.
fn decode_u_coordinate(bytes: &[u8; 32]) -> Field {
    let mut fixed = *bytes;
    fixed[31] &= 0x7f;
    Field::from_le_bytes(&fixed)
}

/// Montgomery ladder exactly as specified in RFC 7748, section 5.
fn ladder(scalar: &[u8; 32], point: &Field) -> Field {
    let mut x2 = Field::ONE;
    let mut z2 = Field::ZERO;
    let mut x3 = *point;
    let mut z3 = Field::ONE;
    let mut swap = 0_u8;
    for bit in (0..255).rev() {
        let word = scalar[bit / 8];
        let bit_set = (word >> (bit % 8)) & 1;
        swap ^= bit_set;
        Field::cswap(swap, &mut x2, &mut x3);
        Field::cswap(swap, &mut z2, &mut z3);
        swap = bit_set;
        ladder_step(point, &mut x2, &mut z2, &mut x3, &mut z3);
    }
    Field::cswap(swap, &mut x2, &mut x3);
    Field::cswap(swap, &mut z2, &mut z3);
    x2.mul(&z2.invert())
}

/// One differential addition-and-doubling step.
fn ladder_step(
    point: &Field,
    first_x: &mut Field,
    first_z: &mut Field,
    second_x: &mut Field,
    second_z: &mut Field,
) {
    let sum2 = first_x.add(first_z);
    let sq_sum2 = sum2.square();
    let dif2 = first_x.sub(first_z);
    let sq_dif2 = dif2.square();
    let gap = sq_sum2.sub(&sq_dif2);
    let sum3 = second_x.add(second_z);
    let dif3 = second_x.sub(second_z);
    let da_term = dif3.mul(&sum2);
    let cb_term = sum3.mul(&dif2);
    *second_x = da_term.add(&cb_term).square();
    *second_z = point.mul(&da_term.sub(&cb_term).square());
    *first_x = sq_sum2.mul(&sq_dif2);
    *first_z = gap.mul(&sq_sum2.add(&gap.mul(&A24)));
}

/// Raw X25519 function: `X25519(scalar, point)` with clamping.
#[must_use]
pub fn x25519(scalar: [u8; 32], point: [u8; 32]) -> [u8; 32] {
    let secret = X25519SecretKey::from_bytes(scalar);
    secret.operate(&point).0
}

#[cfg(test)]
mod debug_oracle {
    use super::{Field, ladder_step};

    fn hex_value(nibble: u8) -> u8 {
        match nibble {
            b'0'..=b'9' => nibble - b'0',
            b'a'..=b'f' => nibble - b'a' + 10,
            b'A'..=b'F' => nibble - b'A' + 10,
            _ => 0,
        }
    }

    fn decode(hex: &str) -> [u8; 32] {
        let bytes = hex.as_bytes();
        let mut out = [0_u8; 32];
        for i in 0..32 {
            let high = hex_value(bytes[2 * i]);
            let low = hex_value(bytes[2 * i + 1]);
            out[i] = (high << 4) | low;
        }
        out
    }

    #[test]
    fn ladder_step_matches_hand_computation() {
        let point = Field::from_u64(11);
        let mut first_x = Field::from_u64(2);
        let mut first_z = Field::from_u64(3);
        let mut second_x = Field::from_u64(5);
        let mut second_z = Field::from_u64(7);
        let sum2 = first_x.add(&first_z);
        assert_eq!(sum2, Field::from_u64(5), "A");
        let sq_sum2 = sum2.square();
        assert_eq!(sq_sum2, Field::from_u64(25), "AA");
        let dif2 = first_x.sub(&first_z);
        assert_eq!(dif2, Field::ZERO.sub(&Field::ONE), "B = -1");
        let sq_dif2 = dif2.square();
        assert_eq!(sq_dif2, Field::ONE, "BB = 1");
        let gap = sq_sum2.sub(&sq_dif2);
        assert_eq!(gap, Field::from_u64(24), "E = 24");
        let sum3 = second_x.add(&second_z);
        assert_eq!(sum3, Field::from_u64(12), "C");
        let dif3 = second_x.sub(&second_z);
        assert_eq!(dif3, Field::ZERO.sub(&Field::from_u64(2)), "D = -2");
        let da_term = dif3.mul(&sum2);
        assert_eq!(da_term, Field::ZERO.sub(&Field::from_u64(10)), "DA = -10");
        let cb_term = sum3.mul(&dif2);
        assert_eq!(cb_term, Field::ZERO.sub(&Field::from_u64(12)), "CB = -12");
        let rate = Field::from_u64(24);
        let scaled = rate.mul(&Field::from_u64(121_665));
        assert_eq!(scaled, Field::from_u64(2_919_960), "a24 * E");
        let inner = Field::from_u64(25).add(&scaled);
        assert_eq!(inner, Field::from_u64(2_919_985), "AA + a24 * E");
        let outer = rate.mul(&inner);
        assert_eq!(outer, Field::from_u64(70_079_640), "E * (AA + a24 * E)");
        super::ladder_step(&point, &mut first_x, &mut first_z, &mut second_x, &mut second_z);
        assert_eq!(first_x, Field::from_u64(25), "x2 = AA * BB");
        assert_eq!(first_z, Field::from_u64(70_079_640), "z2 = E * (AA + a24 * E)");
        assert_eq!(second_x, Field::from_u64(484), "x3 = (DA + CB)^2");
        assert_eq!(second_z, Field::from_u64(44), "z3 = x1 * (DA - CB)^2");
    }

    #[test]
    fn first_step_matches_independent_oracle() {
        let point = Field::from_le_bytes(&decode(
            "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
        ));
        let mut first_x = Field::ONE;
        let mut first_z = Field::ZERO;
        let mut second_x = point;
        let mut second_z = Field::ONE;
        let mut swap = 0_u8;
        let bit_set = 1_u8;
        swap ^= bit_set;
        Field::cswap(swap, &mut first_x, &mut second_x);
        Field::cswap(swap, &mut first_z, &mut second_z);
        ladder_step(&point, &mut first_x, &mut first_z, &mut second_x, &mut second_z);
        assert_eq!(
            first_x.to_le_bytes()[..],
            decode("28d830a1f4d2216b6e41787f9333c8476de7fa88d470aa9dfaaf3f9688f0e717")[..],
            "x2 after bit 254"
        );
        assert_eq!(
            first_z.to_le_bytes()[..],
            decode("405ff5f6bdba9afc9e7dc4d33571b6eb0d94a0082285206ac2ff7780845cb625")[..],
            "z2 after bit 254"
        );
        assert_eq!(
            second_x.to_le_bytes()[..],
            decode("d11c8b27e2a9215d7fe6ff607d37640f100bb1b2d72e73dc7fcbd4b04df57925")[..],
            "x3 after bit 254"
        );
        assert_eq!(
            second_z.to_le_bytes()[..],
            decode("be6fa39d61c1c06cd750069392c47ef1c99991b09bccd6ec40a40e9842af7230")[..],
            "z3 after bit 254"
        );
    }
}
