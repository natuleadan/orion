//! FIPS 205 parameter sets, addressing and hash instantiation.
//!
//! One engine serves all 12 sets: the 12 public types differ only in these
//! constants and in whether the hash backend is SHA2 or SHAKE.

use orion_crypto::{hmac::hmac_sha256, hmac::hmac_sha512, sha256, sha512};

/// Security parameter and byte width of all hash values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlhParams {
    /// Security parameter `n` in bytes (16, 24 or 32).
    pub n: usize,
    /// Hypertree height `h`.
    pub h: u32,
    /// Number of hypertree layers `d`.
    pub d: u32,
    /// XMSS tree height `h'`.
    pub hp: u32,
    /// FORS tree height `a`.
    pub a: u32,
    /// Number of FORS trees `k`.
    pub k: usize,
    /// Message digest length `m`.
    pub m: usize,
    /// Hash backend selector: false = SHA2, true = SHAKE.
    pub shake: bool,
}

/// SLH-DSA-SHA2-128s parameters.
pub const SHA2_128S: SlhParams = SlhParams { n: 16, h: 63, d: 7, hp: 9, a: 12, k: 14, m: 30, shake: false };
/// SLH-DSA-SHA2-128f parameters.
pub const SHA2_128F: SlhParams = SlhParams { n: 16, h: 66, d: 22, hp: 3, a: 6, k: 33, m: 34, shake: false };
/// SLH-DSA-SHAKE-128s parameters.
pub const SHAKE_128S: SlhParams = SlhParams { n: 16, h: 63, d: 7, hp: 9, a: 12, k: 14, m: 30, shake: true };
/// SLH-DSA-SHAKE-128f parameters.
pub const SHAKE_128F: SlhParams = SlhParams { n: 16, h: 66, d: 22, hp: 3, a: 6, k: 33, m: 34, shake: true };
/// SLH-DSA-SHA2-192s parameters.
pub const SHA2_192S: SlhParams = SlhParams { n: 24, h: 63, d: 7, hp: 9, a: 14, k: 17, m: 39, shake: false };
/// SLH-DSA-SHA2-192f parameters.
pub const SHA2_192F: SlhParams = SlhParams { n: 24, h: 66, d: 22, hp: 3, a: 8, k: 33, m: 42, shake: false };
/// SLH-DSA-SHAKE-192s parameters.
pub const SHAKE_192S: SlhParams = SlhParams { n: 24, h: 63, d: 7, hp: 9, a: 14, k: 17, m: 39, shake: true };
/// SLH-DSA-SHAKE-192f parameters.
pub const SHAKE_192F: SlhParams = SlhParams { n: 24, h: 66, d: 22, hp: 3, a: 8, k: 33, m: 42, shake: true };
/// SLH-DSA-SHA2-256s parameters.
pub const SHA2_256S: SlhParams = SlhParams { n: 32, h: 64, d: 8, hp: 8, a: 14, k: 22, m: 47, shake: false };
/// SLH-DSA-SHA2-256f parameters.
pub const SHA2_256F: SlhParams = SlhParams { n: 32, h: 68, d: 17, hp: 4, a: 9, k: 35, m: 49, shake: false };
/// SLH-DSA-SHAKE-256s parameters.
pub const SHAKE_256S: SlhParams = SlhParams { n: 32, h: 64, d: 8, hp: 8, a: 14, k: 22, m: 47, shake: true };
/// SLH-DSA-SHAKE-256f parameters.
pub const SHAKE_256F: SlhParams = SlhParams { n: 32, h: 68, d: 17, hp: 4, a: 9, k: 35, m: 49, shake: true };

impl SlhParams {
    /// WOTS+ chain count (`2n + 3` for `lgw = 4`).
    #[expect(clippy::len_without_is_empty, reason = "fixed WOTS chain count")]
    #[must_use]
    pub const fn len(self) -> usize {
        2 * self.n + 3
    }

    /// Size of a WOTS+ signature in bytes.
    #[must_use]
    pub const fn wots_bytes(self) -> usize {
        self.len() * self.n
    }

    /// Size of an XMSS signature in bytes.
    #[expect(clippy::as_conversions, reason = "const size computation cannot call TryFrom")]
    #[must_use]
    pub const fn xmss_bytes(self) -> usize {
        (self.len() + self.hp as usize) * self.n
    }

    /// Size of a FORS signature in bytes.
    #[expect(clippy::as_conversions, reason = "const size computation cannot call TryFrom")]
    #[must_use]
    pub const fn fors_bytes(self) -> usize {
        self.k * (self.a as usize + 1) * self.n
    }

    /// Total signature size in bytes.
    #[expect(clippy::as_conversions, reason = "const size computation cannot call TryFrom")]
    #[must_use]
    pub const fn sig_bytes(self) -> usize {
        self.n + self.fors_bytes() + (self.h as usize + self.d as usize * self.len()) * self.n
    }

    /// Verification key size (`2n`).
    #[must_use]
    pub const fn pk_bytes(self) -> usize {
        2 * self.n
    }

    /// Signing key size (`4n`).
    #[must_use]
    pub const fn sk_bytes(self) -> usize {
        4 * self.n
    }
}

/// Address constants from FIPS 205 §4.2.
pub(crate) const WOTS_HASH: u32 = 0;
pub(crate) const WOTS_PK: u32 = 1;
pub(crate) const TREE: u32 = 2;
pub(crate) const FORS_TREE: u32 = 3;
pub(crate) const FORS_ROOTS: u32 = 4;
pub(crate) const WOTS_PRF: u32 = 5;
pub(crate) const FORS_PRF: u32 = 6;

/// 32-byte address used by all internal algorithms.
pub(crate) type Adrs = [u8; 32];

/// Writes a big-endian word into an address slice.
fn put(addr: &mut [u8], at: usize, value: u64) {
    let width = addr.len() - at;
    for index in 0..width {
        let shift = 8 * (width - 1 - index);
        addr[at + index] = if shift >= 64 {
            0
        } else {
            u8::try_from((value >> shift) & 0xff).unwrap_or(0)
        };
    }
}

/// Reads a big-endian word from an address slice.
pub(crate) fn get(addr: &[u8], at: usize, width: usize) -> u64 {
    let mut value = 0_u64;
    for byte in addr.iter().skip(at).take(width) {
        value = (value << 8) | u64::from(*byte);
    }
    value
}

pub(crate) fn set_layer(addr: &mut Adrs, layer: u32) {
    put(&mut addr[0..4], 0, u64::from(layer));
}

pub(crate) fn set_tree(addr: &mut Adrs, tree: u64) {
    put(&mut addr[4..16], 0, tree);
}

pub(crate) fn set_type(addr: &mut Adrs, kind: u32) {
    put(&mut addr[16..20], 0, u64::from(kind));
    addr[20..].fill(0);
}

pub(crate) fn set_key_pair(addr: &mut Adrs, value: u32) {
    put(&mut addr[20..24], 0, u64::from(value));
}

pub(crate) fn set_height(addr: &mut Adrs, value: u32) {
    put(&mut addr[24..28], 0, u64::from(value));
}

pub(crate) fn set_index(addr: &mut Adrs, value: u32) {
    put(&mut addr[28..32], 0, u64::from(value));
}

pub(crate) fn key_pair(addr: &Adrs) -> u32 {
    u32::try_from(get(addr, 20, 4)).unwrap_or(0)
}

/// Compresses a 32-byte address to the 22-byte form (FIPS 205 §4.2).
pub(crate) fn compressed(addr: &Adrs) -> [u8; 22] {
    let mut out = [0_u8; 22];
    out[0] = addr[3];
    out[1..9].copy_from_slice(&addr[8..16]);
    out[9] = addr[19];
    out[10..].copy_from_slice(&addr[20..32]);
    out
}

/// Converts a byte string to a big-endian integer.
pub(crate) fn to_int(bytes: &[u8]) -> u64 {
    get(bytes, 0, bytes.len())
}

/// Converts an integer to a big-endian byte string of length `out_len`.
#[must_use]
pub(crate) fn to_byte(value: u64, out_len: usize) -> [u8; 16] {
    let mut out = [0_u8; 16];
    for index in 0..out_len.min(16) {
        out[out_len - 1 - index] = u8::try_from((value >> (8 * index)) & 0xff).unwrap_or(0);
    }
    out
}

/// Extracts `out_len` base-`2^b` digits from the big-endian bits of `bytes`.
#[must_use]
pub(crate) fn base_2b(bytes: &[u8], bits: u32, out_len: usize) -> [u32; 64] {
    let mut out = [0_u32; 64];
    let mut total = 0_u32;
    let mut available = 0_u32;
    let mut at = 0;
    let mask = (1_u32 << bits) - 1;
    for slot in out.iter_mut().take(out_len) {
        while available < bits {
            total = (total << 8) | u32::from(bytes[at]);
            at += 1;
            available += 8;
        }
        available -= bits;
        *slot = (total >> available) & mask;
    }
    out
}

/// MGF1 with SHA-256, used by ``H_msg`` for security category 1.
#[must_use]
pub(crate) fn mgf1_sha256(seed: &[u8], length: usize) -> [u8; 64] {
    let mut out = [0_u8; 64];
    let mut at = 0;
    let mut counter = 0_u32;
    while at < length.min(64) {
        let mut input = [0_u8; 64 + 4];
        input[..seed.len()].copy_from_slice(seed);
        input[seed.len()..seed.len() + 4].copy_from_slice(&counter.to_be_bytes());
        let block = sha256(&input[..seed.len() + 4]);
        let take = (length.min(64) - at).min(32);
        out[at..at + take].copy_from_slice(&block[..take]);
        at += take;
        counter += 1;
    }
    out
}

/// Returns the full SHA-256 digest of seed, address and message; callers truncate to `n` bytes.
#[must_use]
pub(crate) fn hash_sha256(pk_seed: &[u8], n: usize, addr: &Adrs, message: &[u8]) -> [u8; 32] {
    let mut input = [0_u8; 32 + 48 + 22 + 2144];
    let mut at = 0;
    input[..pk_seed.len()].copy_from_slice(pk_seed);
    at += pk_seed.len();
    input[at..at + 64 - n].fill(0);
    at += 64 - n;
    let packed = compressed(addr);
    input[at..at + 22].copy_from_slice(&packed);
    at += 22;
    input[at..at + message.len()].copy_from_slice(message);
    sha256(&input[..at + message.len()])
}

/// `PRF_msg` for the SHA2 category-1 sets.
#[must_use]
pub(crate) fn prf_msg_sha256(sk_prf: &[u8], opt_rand: &[u8], message: &[u8]) -> [u8; 32] {
    let mut input = [0_u8; 16 + 4096];
    input[..opt_rand.len()].copy_from_slice(opt_rand);
    input[opt_rand.len()..opt_rand.len() + message.len()].copy_from_slice(message);
    hmac_sha256(sk_prf, &input[..opt_rand.len() + message.len()])
}

/// `H_msg` for the SHA2 category-1 sets.
#[must_use]
pub(crate) fn h_msg_sha256(r: &[u8], pk_seed: &[u8], pk_root: &[u8], message: &[u8], m: usize) -> [u8; 64] {
    let mut inner = [0_u8; 16 + 16 + 16 + 4096];
    let mut at = 0;
    for part in [r, pk_seed, pk_root, message] {
        inner[at..at + part.len()].copy_from_slice(part);
        at += part.len();
    }
    let inner_hash = sha256(&inner[..at]);
    let mut seed = [0_u8; 16 + 16 + 32];
    seed[..16].copy_from_slice(r);
    seed[16..32].copy_from_slice(pk_seed);
    seed[32..].copy_from_slice(&inner_hash);
    mgf1_sha256(&seed[..64], m)
}

/// MGF1 with SHA-512 for security categories 3 and 5.
#[must_use]
pub(crate) fn mgf1_sha512(seed: &[u8], length: usize) -> [u8; 64] {
    let mut out = [0_u8; 64];
    let mut at = 0;
    let mut counter = 0_u32;
    while at < length.min(64) {
        let mut input = [0_u8; 128 + 4];
        input[..seed.len()].copy_from_slice(seed);
        input[seed.len()..seed.len() + 4].copy_from_slice(&counter.to_be_bytes());
        let block = sha512(&input[..seed.len() + 4]);
        let take = (length.min(64) - at).min(64);
        out[at..at + take].copy_from_slice(&block[..take]);
        at += take;
        counter += 1;
    }
    out
}

/// Address hash with SHA-512 for security categories 3 and 5.
#[must_use]
pub(crate) fn hash_sha512(pk_seed: &[u8], n: usize, addr: &Adrs, message: &[u8]) -> [u8; 64] {
    let mut input = [0_u8; 32 + 96 + 22 + 2144];
    let mut at = 0;
    input[..pk_seed.len()].copy_from_slice(pk_seed);
    at += pk_seed.len();
    input[at..at + 128 - n].fill(0);
    at += 128 - n;
    let packed = compressed(addr);
    input[at..at + 22].copy_from_slice(&packed);
    at += 22;
    input[at..at + message.len()].copy_from_slice(message);
    sha512(&input[..at + message.len()])
}

/// `PRF_msg` for SHA2 security categories 3 and 5.
#[must_use]
pub(crate) fn prf_msg_sha512(sk_prf: &[u8], opt_rand: &[u8], message: &[u8]) -> [u8; 32] {
    let mut input = [0_u8; 32 + 4096];
    input[..opt_rand.len()].copy_from_slice(opt_rand);
    input[opt_rand.len()..opt_rand.len() + message.len()].copy_from_slice(message);
    let digest = hmac_sha512(sk_prf, &input[..opt_rand.len() + message.len()]);
    let mut out = [0_u8; 32];
    out.copy_from_slice(&digest[..32]);
    out
}

/// `H_msg` for SHA2 security categories 3 and 5.
#[must_use]
pub(crate) fn h_msg_sha512(r: &[u8], pk_seed: &[u8], pk_root: &[u8], message: &[u8], m: usize) -> [u8; 64] {
    let mut inner = [0_u8; 32 + 32 + 32 + 4096];
    let mut at = 0;
    for part in [r, pk_seed, pk_root, message] {
        inner[at..at + part.len()].copy_from_slice(part);
        at += part.len();
    }
    let inner_hash = sha512(&inner[..at]);
    let width = r.len();
    let mut seed = [0_u8; 64 + 64];
    seed[..width].copy_from_slice(r);
    seed[width..2 * width].copy_from_slice(pk_seed);
    seed[2 * width..2 * width + 64].copy_from_slice(&inner_hash);
    mgf1_sha512(&seed[..2 * width + 64], m)
}
