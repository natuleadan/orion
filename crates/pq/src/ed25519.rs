//! Sovereign pure-Rust Ed25519 signatures (RFC 8032 §5.1, `#![no_std]`).
//!
//! Uses extended twisted Edwards coordinates over the `2^255 - 19` field and
//! constant-time modulo-`L` scalar arithmetic, with strict SUF-CMA
//! verification: non-canonical `y >= p`, negative zero `x`, small-order `A`
//! or `R` points, and scalars `S >= L` are all rejected fail-closed.

use orion_crypto::Sha512Hasher;

use crate::ed25519_scalar::{is_canonical, mul_add_mod_l, reduce_wide};
use crate::error::PqError;
use crate::field::Field;
use crate::traits::{EntropySource, PqSignature};
use crate::zeroize::Zeroing;

/// Ed25519 public key length in bytes.
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;
/// Ed25519 seed (secret key) length in bytes.
pub const ED25519_SECRET_KEY_LEN: usize = 32;
/// Ed25519 signature length in bytes.
pub const ED25519_SIGNATURE_LEN: usize = 64;

/// Curve constant `d = -121665 / 121666 mod p` (RFC 8032 §5.1).
const EDWARDS_D_BYTES: [u8; 32] = [
    0xa3, 0x78, 0x59, 0x13, 0xca, 0x4d, 0xeb, 0x75, 0xab, 0xd8, 0x41, 0x41, 0x4d, 0x0a, 0x70, 0x00,
    0x98, 0xe8, 0x79, 0x77, 0x79, 0x40, 0xc7, 0x8c, 0x73, 0xfe, 0x6f, 0x2b, 0xee, 0x6c, 0x03, 0x52,
];

/// Square root of `-1` modulo `p` (`2^((p - 1) / 4) mod p`).
const SQRT_M1_BYTES: [u8; 32] = [
    0xb0, 0xa0, 0x0e, 0x4a, 0x27, 0x1b, 0xee, 0xc4, 0x78, 0xe4, 0x2f, 0xad, 0x06, 0x18, 0x43, 0x2f,
    0xa7, 0xd7, 0xfb, 0x3d, 0x99, 0x00, 0x4d, 0x2b, 0x0b, 0xdf, 0xc1, 0x4f, 0x80, 0x24, 0x83, 0x2b,
];

/// Base point `x`-coordinate (RFC 8032 §5.1).
const BASE_X_BYTES: [u8; 32] = [
    0x1a, 0xd5, 0x25, 0x8f, 0x60, 0x2d, 0x56, 0xc9, 0xb2, 0xa7, 0x25, 0x95, 0x60, 0xc7, 0x2c, 0x69,
    0x5c, 0xdc, 0xd6, 0xfd, 0x31, 0xe2, 0xa4, 0xc0, 0xfe, 0x53, 0x6e, 0xcd, 0xd3, 0x36, 0x69, 0x21,
];

/// Base point `y`-coordinate (`4 / 5 mod p`, RFC 8032 §5.1).
const BASE_Y_BYTES: [u8; 32] = [
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
];

/// Prime `p = 2^255 - 19` as four little-endian `u64` limbs for canonical `y` check.
const FIELD_PRIME: [u64; 4] = [
    0xffff_ffff_ffff_ffed,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0x7fff_ffff_ffff_ffff,
];

/// Sovereign Ed25519 signature scheme (RFC 8032, strict SUF-CMA).
#[derive(Debug, Clone, Copy)]
pub struct Ed25519;

/// Extended twisted Edwards point `(X : Y : Z : T)` with `x = X/Z, y = Y/Z, xy = T/Z`.
#[derive(Clone, Copy)]
struct EdwardsPoint {
    x: Field,
    y: Field,
    z: Field,
    t: Field,
}

impl EdwardsPoint {
    const IDENTITY: Self = Self {
        x: Field::ZERO,
        y: Field::ONE,
        z: Field::ONE,
        t: Field::ZERO,
    };

    fn base() -> Self {
        let x = Field::from_le_bytes(&BASE_X_BYTES);
        let y = Field::from_le_bytes(&BASE_Y_BYTES);
        Self { x, y, z: Field::ONE, t: x.mul(&y) }
    }

    /// Unified complete twisted Edwards addition (`a = -1`, RFC 8032 §5.1.4).
    fn add(&self, other: &Self) -> Self {
        let curve_d2 = Field::from_le_bytes(&EDWARDS_D_BYTES);
        let curve_d2 = curve_d2.add(&curve_d2);
        let diff_prod = self.y.sub(&self.x).mul(&other.y.sub(&other.x));
        let sum_prod = self.y.add(&self.x).mul(&other.y.add(&other.x));
        let cross_t = self.t.mul(&curve_d2).mul(&other.t);
        let cross_z = self.z.add(&self.z).mul(&other.z);
        let delta_xy = sum_prod.sub(&diff_prod);
        let delta_zt = cross_z.sub(&cross_t);
        let total_zt = cross_z.add(&cross_t);
        let total_xy = sum_prod.add(&diff_prod);
        Self {
            x: delta_xy.mul(&delta_zt),
            y: total_zt.mul(&total_xy),
            t: delta_xy.mul(&total_xy),
            z: delta_zt.mul(&total_zt),
        }
    }

    /// Point doubling via the unified complete formula.
    fn double(&self) -> Self {
        self.add(self)
    }

    /// Constant-time swap of two points controlled by `choice` (`0` or `1`).
    fn cswap(choice: u8, first: &mut Self, second: &mut Self) {
        Field::cswap(choice, &mut first.x, &mut second.x);
        Field::cswap(choice, &mut first.y, &mut second.y);
        Field::cswap(choice, &mut first.z, &mut second.z);
        Field::cswap(choice, &mut first.t, &mut second.t);
    }

    /// Constant-time scalar multiplication (`[scalar] * self`).
    fn scalar_mul(&self, scalar: &[u8; 32]) -> Self {
        let mut acc = Self::IDENTITY;
        for bit_index in (0..256).rev() {
            acc = acc.double();
            let mut sum = acc.add(self);
            let bit = (scalar[bit_index / 8] >> (bit_index % 8)) & 1;
            Self::cswap(bit, &mut acc, &mut sum);
        }
        acc
    }

    /// Encodes as 32-byte compressed RFC 8032 representation.
    fn to_bytes(self) -> [u8; 32] {
        let inv_z = self.z.invert();
        let x = self.x.mul(&inv_z);
        let y = self.y.mul(&inv_z);
        let mut out = y.to_le_bytes();
        let x_bytes = x.to_le_bytes();
        out[31] |= (x_bytes[0] & 1) << 7;
        out
    }

    /// Returns `true` iff `self` equals the identity element `(0, 1)`.
    fn is_identity(&self) -> bool {
        self.x.is_zero() && self.y.sub(&self.z).is_zero()
    }

    /// Returns `true` iff `8 * self == O` (small-order torsion point).
    fn is_small_order(&self) -> bool {
        self.double().double().double().is_identity()
    }

    /// Strict RFC 8032 point decompression; rejects non-canonical `y >= p` and `-0`.
    fn from_bytes_strict(bytes: &[u8; 32]) -> Result<Self, PqError> {
        let sign_bit = (bytes[31] >> 7) & 1;
        let mut y_raw = *bytes;
        y_raw[31] &= 0x7f;
        if !is_canonical_field(&y_raw) {
            return Err(PqError::InvalidEncoding);
        }
        let y_coord = Field::from_le_bytes(&y_raw);
        let y_sq = y_coord.square();
        let curve_d = Field::from_le_bytes(&EDWARDS_D_BYTES);
        let num = y_sq.sub(&Field::ONE);
        let den = curve_d.mul(&y_sq).add(&Field::ONE);
        let den3 = den.square().mul(&den);
        let den7 = den3.square().mul(&den);
        let num_den7 = num.mul(&den7);
        let mut x_coord = num.mul(&den3).mul(&num_den7.pow_p_minus_5_div_8());
        let check = den.mul(&x_coord.square());
        if check != num {
            if check == num.neg() {
                x_coord = x_coord.mul(&Field::from_le_bytes(&SQRT_M1_BYTES));
            } else {
                return Err(PqError::InvalidEncoding);
            }
        }
        if x_coord.is_zero() && sign_bit == 1 {
            return Err(PqError::InvalidEncoding);
        }
        let x_parity = x_coord.to_le_bytes()[0] & 1;
        if x_parity != sign_bit {
            x_coord = x_coord.neg();
        }
        Ok(Self { x: x_coord, y: y_coord, z: Field::ONE, t: x_coord.mul(&y_coord) })
    }
}

/// Checks whether a 32-byte little-endian integer (top bit clear) is `< 2^255 - 19`.
fn is_canonical_field(bytes: &[u8; 32]) -> bool {
    let mut borrow = 0_u64;
    for i in 0..4 {
        let mut buf = [0_u8; 8];
        buf.copy_from_slice(&bytes[i * 8..(i + 1) * 8]);
        let limb = u64::from_le_bytes(buf);
        let (d1, b1) = limb.overflowing_sub(FIELD_PRIME[i]);
        let (_, b2) = d1.overflowing_sub(borrow);
        borrow = u64::from(b1) | u64::from(b2);
    }
    borrow == 1
}

/// Constant-time equality over 32-byte arrays.
fn ct_eq_32(left: &[u8; 32], right: &[u8; 32]) -> bool {
    let mut diff = 0_u8;
    for i in 0..32 {
        diff |= left[i] ^ right[i];
    }
    diff == 0
}

/// Expands a 32-byte Ed25519 seed into `(clamped_scalar, nonce_prefix)`.
fn expand_seed(seed: &[u8; 32]) -> (Zeroing<[u8; 32]>, Zeroing<[u8; 32]>) {
    let mut hasher = Sha512Hasher::new();
    hasher.update(seed);
    let digest = Zeroing(hasher.finalize());
    let mut scalar = [0_u8; 32];
    let mut prefix = [0_u8; 32];
    scalar.copy_from_slice(&digest[..32]);
    prefix.copy_from_slice(&digest[32..64]);
    scalar[0] &= 0xf8;
    scalar[31] &= 0x7f;
    scalar[31] |= 0x40;
    (Zeroing(scalar), Zeroing(prefix))
}

impl Ed25519 {
    /// Derives the 32-byte Ed25519 public key from a 32-byte seed.
    #[must_use]
    pub fn public_key_from_seed(seed: &[u8; ED25519_SECRET_KEY_LEN]) -> [u8; ED25519_PUBLIC_KEY_LEN] {
        let (scalar, _prefix) = expand_seed(seed);
        EdwardsPoint::base().scalar_mul(&scalar).to_bytes()
    }

    /// Signs `message` deterministically per RFC 8032 §5.1.6.
    #[must_use]
    pub fn sign_bytes(
        seed: &[u8; ED25519_SECRET_KEY_LEN],
        message: &[u8],
    ) -> [u8; ED25519_SIGNATURE_LEN] {
        let (scalar, prefix) = expand_seed(seed);
        let public = EdwardsPoint::base().scalar_mul(&scalar).to_bytes();

        let mut r_hasher = Sha512Hasher::new();
        r_hasher.update(&*prefix);
        r_hasher.update(message);
        let r_digest = Zeroing(r_hasher.finalize());
        let r_scalar = Zeroing(reduce_wide(&r_digest));
        let r_point = EdwardsPoint::base().scalar_mul(&r_scalar).to_bytes();

        let mut k_hasher = Sha512Hasher::new();
        k_hasher.update(&r_point);
        k_hasher.update(&public);
        k_hasher.update(message);
        let k_digest = k_hasher.finalize();
        let k_scalar = reduce_wide(&k_digest);

        let s_scalar = mul_add_mod_l(&k_scalar, &scalar, &r_scalar);
        let mut sig = [0_u8; ED25519_SIGNATURE_LEN];
        sig[..32].copy_from_slice(&r_point);
        sig[32..64].copy_from_slice(&s_scalar);
        sig
    }

    /// Verifies `signature` over `message` under `public_key` with strict SUF-CMA checks.
    ///
    /// # Errors
    ///
    /// Returns [`PqError::InvalidSignature`] if `public_key` or `R` is non-canonical
    /// or small-order, if `S >= L`, or if `[S]B != R + [k]A`.
    pub fn verify_bytes(
        public_key: &[u8; ED25519_PUBLIC_KEY_LEN],
        message: &[u8],
        signature: &[u8; ED25519_SIGNATURE_LEN],
    ) -> Result<(), PqError> {
        let Ok(a_point) = EdwardsPoint::from_bytes_strict(public_key) else {
            return Err(PqError::InvalidSignature);
        };
        if a_point.is_small_order() {
            return Err(PqError::InvalidSignature);
        }
        let mut r_bytes = [0_u8; 32];
        let mut s_bytes = [0_u8; 32];
        r_bytes.copy_from_slice(&signature[..32]);
        s_bytes.copy_from_slice(&signature[32..64]);
        if !is_canonical(&s_bytes) {
            return Err(PqError::InvalidSignature);
        }
        let Ok(r_point) = EdwardsPoint::from_bytes_strict(&r_bytes) else {
            return Err(PqError::InvalidSignature);
        };
        if r_point.is_small_order() {
            return Err(PqError::InvalidSignature);
        }

        let mut k_hasher = Sha512Hasher::new();
        k_hasher.update(&r_bytes);
        k_hasher.update(public_key);
        k_hasher.update(message);
        let k_scalar = reduce_wide(&k_hasher.finalize());

        let lhs = EdwardsPoint::base().scalar_mul(&s_bytes).to_bytes();
        let rhs = r_point.add(&a_point.scalar_mul(&k_scalar)).to_bytes();
        if ct_eq_32(&lhs, &rhs) {
            Ok(())
        } else {
            Err(PqError::InvalidSignature)
        }
    }
}

impl PqSignature for Ed25519 {
    const PUBLIC_KEY_LEN: usize = ED25519_PUBLIC_KEY_LEN;
    const SECRET_KEY_LEN: usize = ED25519_SECRET_KEY_LEN;
    const SIGNATURE_LEN: usize = ED25519_SIGNATURE_LEN;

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
        let mut seed = Zeroing([0_u8; ED25519_SECRET_KEY_LEN]);
        entropy.fill_bytes(&mut *seed)?;
        let public = Self::public_key_from_seed(&seed);
        secret_key_out.copy_from_slice(&*seed);
        public_key_out.copy_from_slice(&public);
        Ok(())
    }

    fn sign(
        secret_key: &[u8],
        message: &[u8],
        signature_out: &mut [u8],
    ) -> Result<(), PqError> {
        let Ok(seed) = <[u8; ED25519_SECRET_KEY_LEN]>::try_from(secret_key) else {
            return Err(PqError::InvalidLength);
        };
        if signature_out.len() != Self::SIGNATURE_LEN {
            return Err(PqError::InvalidLength);
        }
        let seed = Zeroing(seed);
        let sig = Self::sign_bytes(&seed, message);
        signature_out.copy_from_slice(&sig);
        Ok(())
    }

    fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), PqError> {
        let Ok(pk) = <[u8; ED25519_PUBLIC_KEY_LEN]>::try_from(public_key) else {
            return Err(PqError::InvalidLength);
        };
        let Ok(sig) = <[u8; ED25519_SIGNATURE_LEN]>::try_from(signature) else {
            return Err(PqError::InvalidLength);
        };
        Self::verify_bytes(&pk, message, &sig)
    }
}
