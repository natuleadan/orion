//! Pure Rust SHA-256 and append-only `DigestChain`.

use core::fmt;

use crate::ct::ct_eq;
use crate::error::CryptoError;

const INITIAL_STATE: [u32; 8] = [
    0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a,
    0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19,
];

const K: [u32; 64] = [
    0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5,
    0x3956_c25b, 0x59f1_11f1, 0x923f_82a4, 0xab1c_5ed5,
    0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3,
    0x72be_5d74, 0x80de_b1fe, 0x9bdc_06a7, 0xc19b_f174,
    0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc,
    0x2de9_2c6f, 0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da,
    0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7,
    0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967,
    0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc, 0x5338_0d13,
    0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85,
    0xa2bf_e8a1, 0xa81a_664b, 0xc24b_8b70, 0xc76c_51a3,
    0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070,
    0x19a4_c116, 0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5,
    0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
    0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208,
    0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7, 0xc671_78f2,
];

/// Incremental SHA-256 hasher using O(1) RAM.
///
/// # Examples
///
/// ```
/// use orion_crypto::Sha256Hasher;
///
/// let mut hasher = Sha256Hasher::new();
/// hasher.update(b"abc");
/// let digest = hasher.finalize();
/// assert_eq!(digest[0], 0xba);
/// ```
#[derive(Clone, Copy)]
pub struct Sha256Hasher {
    state: [u32; 8],
    buffer: [u8; 64],
    buffer_len: usize,
    total_len: u64,
}

impl Sha256Hasher {
    /// Creates a new SHA-256 hasher initialized to the standard IV.
    pub const fn new() -> Self {
        Self {
            state: INITIAL_STATE,
            buffer: [0_u8; 64],
            buffer_len: 0,
            total_len: 0,
        }
    }

    /// Feeds additional input bytes into the hasher.
    pub fn update(&mut self, mut data: &[u8]) {
        let added = u64::try_from(data.len()).unwrap_or(u64::MAX);
        self.total_len = self.total_len.wrapping_add(added);

        if self.buffer_len > 0 {
            let take = data.len().min(64 - self.buffer_len);
            self.buffer[self.buffer_len..self.buffer_len + take].copy_from_slice(&data[..take]);
            self.buffer_len += take;
            data = &data[take..];

            if self.buffer_len == 64 {
                let block = self.buffer;
                compress_block(&mut self.state, &block);
                self.buffer_len = 0;
            }
        }

        while data.len() >= 64 {
            let (chunk, rest) = data.split_at(64);
            let mut block = [0_u8; 64];
            block.copy_from_slice(chunk);
            compress_block(&mut self.state, &block);
            data = rest;
        }

        if !data.is_empty() {
            self.buffer[..data.len()].copy_from_slice(data);
            self.buffer_len = data.len();
        }
    }

    /// Finalizes the hash and returns the 32-byte digest.
    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buffer[self.buffer_len] = 0x80;
        self.buffer_len += 1;

        if self.buffer_len > 56 {
            self.buffer[self.buffer_len..64].fill(0);
            let block = self.buffer;
            compress_block(&mut self.state, &block);
            self.buffer_len = 0;
        }

        self.buffer[self.buffer_len..56].fill(0);
        self.buffer[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buffer;
        compress_block(&mut self.state, &block);

        let mut out = [0_u8; 32];
        for (chunk, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(self.state.iter()) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

impl Default for Sha256Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for Sha256Hasher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sha256Hasher")
            .field("total_len", &self.total_len)
            .finish_non_exhaustive()
    }
}

/// Computes the SHA-256 digest of `data` in one shot.
///
/// # Examples
///
/// ```
/// use orion_crypto::sha256;
///
/// let digest = sha256(b"");
/// assert_eq!(digest[0], 0xe3);
/// ```
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256Hasher::new();
    hasher.update(data);
    hasher.finalize()
}

#[expect(clippy::many_single_char_names, reason = "standard SHA-256 compression variables")]
fn compress_block(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0_u32; 64];
    for (dst, chunk) in w[..16].iter_mut().zip(block.as_chunks::<4>().0) {
        *dst = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;

    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// Append-only SHA-256 hash chain linking records against tampering.
///
/// Each appended record updates the head digest as:
/// `head = SHA256(prev_head || seq.to_be_bytes() || record.len().to_be_bytes() || record)`.
///
/// # Examples
///
/// ```
/// use orion_crypto::DigestChain;
///
/// let mut chain = DigestChain::new();
/// chain.append(b"event-1");
/// let head = chain.append(b"event-2");
/// assert!(DigestChain::verify_all([0_u8; 32], [&b"event-1"[..], &b"event-2"[..]], head).is_ok());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DigestChain {
    head: [u8; 32],
    seq: u64,
}

impl DigestChain {
    /// Creates a new digest chain with an all-zero genesis digest.
    pub const fn new() -> Self {
        Self {
            head: [0_u8; 32],
            seq: 0,
        }
    }

    /// Creates a new digest chain seeded with a domain-separated genesis hash.
    pub fn with_domain(domain: &[u8]) -> Self {
        Self {
            head: sha256(domain),
            seq: 0,
        }
    }

    /// Returns the current head digest.
    pub const fn head(&self) -> [u8; 32] {
        self.head
    }

    /// Returns the number of appended records.
    pub const fn len(&self) -> u64 {
        self.seq
    }

    /// Returns `true` if no records have been appended yet.
    pub const fn is_empty(&self) -> bool {
        self.seq == 0
    }

    /// Appends `record` to the chain and returns the new head digest.
    pub fn append(&mut self, record: &[u8]) -> [u8; 32] {
        let next = step_digest(self.head, self.seq, record);
        self.head = next;
        self.seq = self.seq.wrapping_add(1);
        next
    }

    /// Verifies that `records` starting from `genesis` produce `expected_head`.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::ChainTampered`] if the computed head differs from
    /// `expected_head`.
    pub fn verify_all<'a>(
        genesis: [u8; 32],
        records: impl IntoIterator<Item = &'a [u8]>,
        expected_head: [u8; 32],
    ) -> Result<(), CryptoError> {
        let mut head = genesis;
        let mut seq = 0_u64;
        for record in records {
            head = step_digest(head, seq, record);
            seq = seq.wrapping_add(1);
        }
        if ct_eq(&head, &expected_head) {
            Ok(())
        } else {
            Err(CryptoError::ChainTampered)
        }
    }
}

impl Default for DigestChain {
    fn default() -> Self {
        Self::new()
    }
}

fn step_digest(prev: [u8; 32], seq: u64, record: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256Hasher::new();
    hasher.update(&prev);
    hasher.update(&seq.to_be_bytes());
    let len = u64::try_from(record.len()).unwrap_or(u64::MAX);
    hasher.update(&len.to_be_bytes());
    hasher.update(record);
    hasher.finalize()
}
