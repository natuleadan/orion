//! Keccak permutation and SHA-3 / SHAKE XOFs (FIPS 202).
//!
//! Pure-Rust sponge with fixed-size buffers: no allocator, no tables
//! beyond the round constants and rotation offsets below. All
//! arithmetic is wrapping shifts and XORs, so absorption and squeezing
//! run in fixed time for a given length.
//!
//! # Examples
//!
//! ```
//! use orion_pq::shake::{sha3_256, shake128_once};
//!
//! let digest = sha3_256(b"abc");
//! assert_eq!(digest[0], 0x3a, "fips 202 spot check");
//! let mut out = [0_u8; 32];
//! shake128_once(b"", &mut out);
//! assert_eq!(out[0], 0x7f, "fips 202 spot check");
//! ```

use core::fmt;
use core::hint::black_box;
use core::sync::atomic::{Ordering, compiler_fence};
#[cfg(test)]
use core::sync::atomic::AtomicUsize;

use crate::zeroize::wipe_bytes;

#[cfg(test)]
static WIPE_CALLS: AtomicUsize = AtomicUsize::new(0);

/// Keccak-f\[1600\] round constants (FIPS 202 section 3.2).
const ROUND_CONSTANTS: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// Lane rotation offsets `ROTATION[x][y]` (FIPS 202 table 2).
const ROTATION: [[u32; 5]; 5] = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
];

/// Largest rate served here (SHAKE128), backing every sponge buffer.
const MAX_RATE: usize = 168;

/// Core sponge state: 25 little-endian lanes plus a byte buffer.
struct Sponge {
    /// Permutation state.
    lanes: [u64; 25],
    /// Pending input bytes.
    buf: [u8; MAX_RATE],
    /// Bytes currently staged in `buf`.
    used: usize,
    /// Rate in bytes.
    rate: usize,
    /// Next byte to serve while squeezing.
    pos: usize,
    /// Marks this sponge for the drop-wipe counter in tests.
    #[cfg(test)]
    wipe_marker: bool,
}

impl Sponge {
    /// Creates an empty sponge with the given byte rate.
    fn new(rate: usize) -> Self {
        Self {
            lanes: [0_u64; 25],
            buf: [0_u8; MAX_RATE],
            used: 0,
            rate,
            pos: 0,
            #[cfg(test)]
            wipe_marker: false,
        }
    }

    /// Reads lane `lane` byte `offset` as a byte.
    fn get_byte(lanes: &[u64; 25], index: usize) -> u8 {
        let shift = (index % 8) * 8;
        u8::try_from((lanes[index / 8] >> shift) & 0xff).unwrap_or(0)
    }

    /// XORs `byte` into the state at byte `index`.
    fn xor_byte(lanes: &mut [u64; 25], index: usize, byte: u8) {
        let shift = (index % 8) * 8;
        lanes[index / 8] ^= u64::from(byte) << shift;
    }

    /// XORs a full-rate block from `block` into the state and permutes.
    fn absorb_block(&mut self, block: &[u8]) {
        for (index, byte) in block.iter().enumerate() {
            Self::xor_byte(&mut self.lanes, index, *byte);
        }
        keccak_f(&mut self.lanes);
    }

    /// Absorbs input, permuting whenever a full block accumulates.
    fn absorb(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            let room = self.rate - self.used;
            let take = if input.len() < room { input.len() } else { room };
            self.buf[self.used..self.used + take].copy_from_slice(&input[..take]);
            self.used += take;
            input = &input[take..];
            if self.used == self.rate {
                let mut block = [0_u8; MAX_RATE];
                block[..self.rate].copy_from_slice(&self.buf[..self.rate]);
                self.absorb_block(&block[..self.rate]);
                self.used = 0;
            }
        }
    }

    /// Applies `pad10*1` with `suffix` and permutes into squeeze mode.
    fn finalize(&mut self, suffix: u8) {
        let mut block = [0_u8; MAX_RATE];
        block[..self.used].copy_from_slice(&self.buf[..self.used]);
        for (index, byte) in block.iter().enumerate().take(self.used) {
            Self::xor_byte(&mut self.lanes, index, *byte);
        }
        Self::xor_byte(&mut self.lanes, self.used, suffix);
        Self::xor_byte(&mut self.lanes, self.rate - 1, 0x80);
        keccak_f(&mut self.lanes);
        self.used = 0;
        self.pos = 0;
    }

    /// Serves `out.len()` bytes, permuting whenever the block runs out.
    fn squeeze_into(&mut self, out: &mut [u8]) {
        let mut at = 0;
        while at < out.len() {
            if self.pos == self.rate {
                keccak_f(&mut self.lanes);
                self.pos = 0;
            }
            out[at] = Self::get_byte(&self.lanes, self.pos);
            self.pos += 1;
            at += 1;
        }
    }

    /// Clears lanes and buffered input through optimizer barriers.
    fn wipe(&mut self) {
        wipe_bytes(&mut self.buf[..self.rate]);
        self.lanes.fill(0);
        let _ = black_box(&self.lanes);
        compiler_fence(Ordering::SeqCst);
        self.used = 0;
        self.pos = 0;
        #[cfg(test)]
        if self.wipe_marker {
            WIPE_CALLS.fetch_add(1, Ordering::SeqCst);
        }
    }
}

impl Drop for Sponge {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Keccak-f\[1600\] permutation over 24 rounds.
fn keccak_f(lanes: &mut [u64; 25]) {
    let lane = |x: usize, y: usize| -> usize { x + 5 * y };
    for round in ROUND_CONSTANTS {
        let mut column = [0_u64; 5];
        for x in 0..5 {
            column[x] = lanes[lane(x, 0)]
                ^ lanes[lane(x, 1)]
                ^ lanes[lane(x, 2)]
                ^ lanes[lane(x, 3)]
                ^ lanes[lane(x, 4)];
        }
        for x in 0..5 {
            let spread = column[(x + 4) % 5] ^ column[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                lanes[lane(x, y)] ^= spread;
            }
        }
        let mut staged = [0_u64; 25];
        for x in 0..5 {
            for y in 0..5 {
                let target_x = y;
                let target_y = (2 * x + 3 * y) % 5;
                staged[lane(target_x, target_y)] = lanes[lane(x, y)].rotate_left(ROTATION[x][y]);
            }
        }
        for x in 0..5 {
            for y in 0..5 {
                lanes[lane(x, y)] = staged[lane(x, y)]
                    ^ (!staged[lane((x + 1) % 5, y)] & staged[lane((x + 2) % 5, y)]);
            }
        }
        lanes[0] ^= round;
    }
}

/// SHAKE128 extendable output with `rate = 168`.
pub struct Shake128 {
    /// Inner sponge (absorbing until the first squeeze).
    inner: Sponge,
    /// Whether output started (absorb closed after this point).
    started: bool,
}

impl fmt::Debug for Shake128 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Shake128([REDACTED])")
    }
}

impl Shake128 {
    /// Creates an empty SHAKE128 reader.
    #[must_use]
    pub fn new() -> Self {
        Self { inner: Sponge::new(168), started: false }
    }

    /// Absorbs input before any squeeze.
    ///
    /// # Panics
    ///
    /// Panics if a squeeze has already started.
    pub fn absorb(&mut self, input: &[u8]) {
        assert!(!self.started, "absorb after squeeze has started");
        self.inner.absorb(input);
    }

    /// Squeezes output; the first call closes absorption with `0x1f`.
    pub fn squeeze(&mut self, out: &mut [u8]) {
        if !self.started {
            self.inner.finalize(0x1f);
            self.started = true;
        }
        self.inner.squeeze_into(out);
    }
}

impl Default for Shake128 {
    fn default() -> Self {
        Self::new()
    }
}

/// SHAKE256 extendable output with `rate = 136`.
pub struct Shake256 {
    /// Inner sponge (absorbing until the first squeeze).
    inner: Sponge,
    /// Whether output started (absorb closed after this point).
    started: bool,
}

impl fmt::Debug for Shake256 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Shake256([REDACTED])")
    }
}

impl Shake256 {
    /// Creates an empty SHAKE256 reader.
    #[must_use]
    pub fn new() -> Self {
        Self { inner: Sponge::new(136), started: false }
    }

    /// Absorbs input before any squeeze.
    ///
    /// # Panics
    ///
    /// Panics if a squeeze has already started.
    pub fn absorb(&mut self, input: &[u8]) {
        assert!(!self.started, "absorb after squeeze has started");
        self.inner.absorb(input);
    }

    /// Squeezes output; the first call closes absorption with `0x1f`.
    pub fn squeeze(&mut self, out: &mut [u8]) {
        if !self.started {
            self.inner.finalize(0x1f);
            self.started = true;
        }
        self.inner.squeeze_into(out);
    }
}

impl Default for Shake256 {
    fn default() -> Self {
        Self::new()
    }
}

/// Runs the sponge once with `rate` and domain `suffix`.
fn once(input: &[u8], rate: usize, suffix: u8, out: &mut [u8]) {
    let mut sponge = Sponge::new(rate);
    sponge.absorb(input);
    sponge.finalize(suffix);
    sponge.squeeze_into(out);
}

/// SHAKE128 one-shot.
pub fn shake128_once(input: &[u8], out: &mut [u8]) {
    once(input, 168, 0x1f, out);
}

/// SHAKE256 one-shot.
pub fn shake256_once(input: &[u8], out: &mut [u8]) {
    once(input, 136, 0x1f, out);
}

/// SHA3-256 digest (FIPS 202 section 6.1).
#[must_use]
pub fn sha3_256(input: &[u8]) -> [u8; 32] {
    let mut out = [0_u8; 32];
    once(input, 136, 0x06, &mut out);
    out
}

/// SHA3-512 digest (FIPS 202 section 6.1).
#[must_use]
pub fn sha3_512(input: &[u8]) -> [u8; 64] {
    let mut out = [0_u8; 64];
    once(input, 72, 0x06, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::{sha3_256, sha3_512, shake128_once, shake256_once, Shake128, Shake256};

    fn decode_hex_32(text: &str) -> [u8; 32] {
        let mut out = [0_u8; 32];
        for (index, slot) in out.iter_mut().enumerate() {
            slot.clone_from(&u8::from_str_radix(&text[2 * index..2 * index + 2], 16).expect("hex"));
        }
        out
    }

    fn decode_hex_64(text: &str) -> [u8; 64] {
        let mut out = [0_u8; 64];
        for (index, slot) in out.iter_mut().enumerate() {
            slot.clone_from(&u8::from_str_radix(&text[2 * index..2 * index + 2], 16).expect("hex"));
        }
        out
    }

    #[test]
    fn sha3_256_matches_fips_202_vectors() {
        assert_eq!(
            sha3_256(b""),
            decode_hex_32("a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"),
            "empty"
        );
        assert_eq!(
            sha3_256(b"abc"),
            decode_hex_32("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"),
            "abc"
        );
    }

    #[test]
    fn sha3_512_matches_fips_202_vectors() {
        assert_eq!(
            sha3_512(b""),
            decode_hex_64("a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"),
            "empty"
        );
        assert_eq!(
            sha3_512(b"abc"),
            decode_hex_64("b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"),
            "abc"
        );
    }

    #[test]
    fn shake128_matches_fips_202_vector() {
        let mut out = [0_u8; 32];
        shake128_once(b"", &mut out);
        assert_eq!(
            out,
            decode_hex_32("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"),
            "empty xof"
        );
    }

    #[test]
    fn shake256_matches_fips_202_vector() {
        let mut out = [0_u8; 64];
        shake256_once(b"", &mut out);
        assert_eq!(
            out,
            decode_hex_64("46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be"),
            "empty xof"
        );
    }

    #[test]
    fn streaming_matches_one_shot_and_splits() {
        let mut first = Shake128::new();
        first.absorb(b"ab");
        first.absorb(b"c");
        let mut streamed = [0_u8; 64];
        first.squeeze(&mut streamed[..32]);
        first.squeeze(&mut streamed[32..]);
        let mut single = [0_u8; 64];
        shake128_once(b"abc", &mut single);
        assert_eq!(streamed, single, "split squeeze matches");
        let mut other = Shake256::new();
        other.absorb(b"abc");
        let mut single256 = [0_u8; 64];
        shake256_once(b"abc", &mut single256);
        let mut streamed256 = [0_u8; 64];
        other.squeeze(&mut streamed256);
        assert_eq!(streamed256, single256, "256 matches");
        assert_ne!(single[..32], streamed256[..32], "domains differ");
    }

    #[test]
    fn sponge_state_is_wiped_on_drop() {
        let before = super::WIPE_CALLS.load(core::sync::atomic::Ordering::SeqCst);
        {
            let mut sponge = super::Sponge::new(136);
            sponge.wipe_marker = true;
            sponge.absorb(b"secret seed material");
            let mut out = [0_u8; 32];
            sponge.finalize(0x1f);
            sponge.squeeze_into(&mut out);
        }
        assert_eq!(
            super::WIPE_CALLS.load(core::sync::atomic::Ordering::SeqCst),
            before + 1,
            "drop clears sponge state"
        );

        let mut sponge = super::Sponge::new(136);
        sponge.absorb(b"secret seed material");
        sponge.wipe();
        assert!(sponge.lanes.iter().all(|lane| *lane == 0), "lanes cleared");
        assert!(sponge.buf[..sponge.rate].iter().all(|byte| *byte == 0), "buffer cleared");
    }
}
