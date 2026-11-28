//! Pure Rust SHA-384 and SHA-512 hashers (`#![no_std]`).

const SHA384_IV: [u64; 8] = [
    0xcbbb_9d5d_c105_9ed8, 0x629a_292a_367c_d507,
    0x9159_015a_3070_dd17, 0x152f_ecd8_f70e_5939,
    0x6733_2667_ffc0_0b31, 0x8eb4_4a87_6858_1511,
    0xdb0c_2e0d_64f9_8fa7, 0x47b5_481d_befa_4fa4,
];

const SHA512_IV: [u64; 8] = [
    0x6a09_e667_f3bc_c908, 0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b, 0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1, 0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b, 0x5be0_cd19_137e_2179,
];

const K512: [u64; 80] = [
    0x428a_2f98_d728_ae22, 0x7137_4491_23ef_65cd, 0xb5c0_fbcf_ec4d_3b2f, 0xe9b5_dba5_8189_dbbc,
    0x3956_c25b_f348_b538, 0x59f1_11f1_b605_d019, 0x923f_82a4_af19_4f9b, 0xab1c_5ed5_da6d_8118,
    0xd807_aa98_a303_0242, 0x1283_5b01_4570_6fbe, 0x2431_85be_4ee4_b28c, 0x550c_7dc3_d5ff_b4e2,
    0x72be_5d74_f27b_896f, 0x80de_b1fe_3b16_96b1, 0x9bdc_06a7_25c7_1235, 0xc19b_f174_cf69_2694,
    0xe49b_69c1_9ef1_4ad2, 0xefbe_4786_384f_25e3, 0x0fc1_9dc6_8b8c_d5b5, 0x240c_a1cc_77ac_9c65,
    0x2de9_2c6f_592b_0275, 0x4a74_84aa_6ea6_e483, 0x5cb0_a9dc_bd41_fbd4, 0x76f9_88da_8311_53b5,
    0x983e_5152_ee66_dfab, 0xa831_c66d_2db4_3210, 0xb003_27c8_98fb_213f, 0xbf59_7fc7_beef_0ee4,
    0xc6e0_0bf3_3da8_8fc2, 0xd5a7_9147_930a_a725, 0x06ca_6351_e003_826f, 0x1429_2967_0a0e_6e70,
    0x27b7_0a85_46d2_2ffc, 0x2e1b_2138_5c26_c926, 0x4d2c_6dfc_5ac4_2aed, 0x5338_0d13_9d95_b3df,
    0x650a_7354_8baf_63de, 0x766a_0abb_3c77_b2a8, 0x81c2_c92e_47ed_aee6, 0x9272_2c85_1482_353b,
    0xa2bf_e8a1_4cf1_0364, 0xa81a_664b_bc42_3001, 0xc24b_8b70_d0f8_9791, 0xc76c_51a3_0654_be30,
    0xd192_e819_d6ef_5218, 0xd699_0624_5565_a910, 0xf40e_3585_5771_202a, 0x106a_a070_32bb_d1b8,
    0x19a4_c116_b8d2_d0c8, 0x1e37_6c08_5141_ab53, 0x2748_774c_df8e_eb99, 0x34b0_bcb5_e19b_48a8,
    0x391c_0cb3_c5c9_5a63, 0x4ed8_aa4a_e341_8acb, 0x5b9c_ca4f_7763_e373, 0x682e_6ff3_d6b2_b8a3,
    0x748f_82ee_5def_b2fc, 0x78a5_636f_4317_2f60, 0x84c8_7814_a1f0_ab72, 0x8cc7_0208_1a64_39ec,
    0x90be_fffa_2363_1e28, 0xa450_6ceb_de82_bde9, 0xbef9_a3f7_b2c6_7915, 0xc671_78f2_e372_532b,
    0xca27_3ece_ea26_619c, 0xd186_b8c7_21c0_c207, 0xeada_7dd6_cde0_eb1e, 0xf57d_4f7f_ee6e_d178,
    0x06f0_67aa_7217_6fba, 0x0a63_7dc5_a2c8_98a6, 0x113f_9804_bef9_0dae, 0x1b71_0b35_131c_471b,
    0x28db_77f5_2304_7d84, 0x32ca_ab7b_40c7_2493, 0x3c9e_be0a_15c9_bebc, 0x431d_67c4_9c10_0d4c,
    0x4cc5_d4be_cb3e_42b6, 0x597f_299c_fc65_7e2a, 0x5fcb_6fab_3ad6_faec, 0x6c44_198c_4a47_5817,
];

#[derive(Clone, Copy)]
struct Sha512Core {
    state: [u64; 8],
    buffer: [u8; 128],
    buffer_len: usize,
    total_len: u128,
}

impl Sha512Core {
    const fn new(iv: [u64; 8]) -> Self {
        Self {
            state: iv,
            buffer: [0_u8; 128],
            buffer_len: 0,
            total_len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        let added = u128::try_from(data.len()).unwrap_or(u128::MAX);
        self.total_len = self.total_len.wrapping_add(added);

        if self.buffer_len > 0 {
            let take = data.len().min(128 - self.buffer_len);
            self.buffer[self.buffer_len..self.buffer_len + take].copy_from_slice(&data[..take]);
            self.buffer_len += take;
            data = &data[take..];

            if self.buffer_len == 128 {
                let block = self.buffer;
                compress_512(&mut self.state, &block);
                self.buffer_len = 0;
            }
        }

        while data.len() >= 128 {
            let (chunk, rest) = data.split_at(128);
            let mut block = [0_u8; 128];
            block.copy_from_slice(chunk);
            compress_512(&mut self.state, &block);
            data = rest;
        }

        if !data.is_empty() {
            self.buffer[..data.len()].copy_from_slice(data);
            self.buffer_len = data.len();
        }
    }

    fn finalize_words(mut self) -> [u64; 8] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buffer[self.buffer_len] = 0x80;
        self.buffer_len += 1;

        if self.buffer_len > 112 {
            self.buffer[self.buffer_len..].fill(0);
            let block = self.buffer;
            compress_512(&mut self.state, &block);
            self.buffer = [0_u8; 128];
            self.buffer_len = 0;
        }

        self.buffer[self.buffer_len..112].fill(0);
        self.buffer[112..128].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buffer;
        compress_512(&mut self.state, &block);
        self.state
    }
}

fn compress_512(state: &mut [u64; 8], block: &[u8; 128]) {
    let mut schedule = [0_u64; 80];
    for (i, word) in schedule.iter_mut().take(16).enumerate() {
        let offset = i * 8;
        *word = u64::from_be_bytes([
            block[offset],
            block[offset + 1],
            block[offset + 2],
            block[offset + 3],
            block[offset + 4],
            block[offset + 5],
            block[offset + 6],
            block[offset + 7],
        ]);
    }
    for i in 16..80 {
        let s0 = schedule[i - 15].rotate_right(1)
            ^ schedule[i - 15].rotate_right(8)
            ^ (schedule[i - 15] >> 7);
        let s1 = schedule[i - 2].rotate_right(19)
            ^ schedule[i - 2].rotate_right(61)
            ^ (schedule[i - 2] >> 6);
        schedule[i] = schedule[i - 16]
            .wrapping_add(s0)
            .wrapping_add(schedule[i - 7])
            .wrapping_add(s1);
    }

    let [mut va, mut vb, mut vc, mut vd, mut ve, mut vf, mut vg, mut vh] = *state;
    for i in 0..80 {
        let s1 = ve.rotate_right(14) ^ ve.rotate_right(18) ^ ve.rotate_right(41);
        let ch = (ve & vf) ^ ((!ve) & vg);
        let temp1 = vh
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K512[i])
            .wrapping_add(schedule[i]);
        let s0 = va.rotate_right(28) ^ va.rotate_right(34) ^ va.rotate_right(39);
        let maj = (va & vb) ^ (va & vc) ^ (vb & vc);
        let temp2 = s0.wrapping_add(maj);

        vh = vg;
        vg = vf;
        vf = ve;
        ve = vd.wrapping_add(temp1);
        vd = vc;
        vc = vb;
        vb = va;
        va = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(va);
    state[1] = state[1].wrapping_add(vb);
    state[2] = state[2].wrapping_add(vc);
    state[3] = state[3].wrapping_add(vd);
    state[4] = state[4].wrapping_add(ve);
    state[5] = state[5].wrapping_add(vf);
    state[6] = state[6].wrapping_add(vg);
    state[7] = state[7].wrapping_add(vh);
}

/// Incremental SHA-384 hasher using O(1) RAM.
///
/// # Examples
///
/// ```
/// use orion_crypto::Sha384Hasher;
///
/// let mut hasher = Sha384Hasher::new();
/// hasher.update(b"abc");
/// let digest = hasher.finalize();
/// assert_eq!(digest[0], 0xcb);
/// ```
#[derive(Clone, Copy)]
pub struct Sha384Hasher {
    core: Sha512Core,
}

impl Sha384Hasher {
    /// Creates a new SHA-384 hasher initialized to the standard IV.
    pub const fn new() -> Self {
        Self {
            core: Sha512Core::new(SHA384_IV),
        }
    }

    /// Feeds additional input bytes into the hasher.
    pub fn update(&mut self, data: &[u8]) {
        self.core.update(data);
    }

    /// Finalizes the hash and returns the 48-byte digest.
    pub fn finalize(self) -> [u8; 48] {
        let words = self.core.finalize_words();
        let mut out = [0_u8; 48];
        for (i, word) in words.iter().take(6).enumerate() {
            out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

impl Default for Sha384Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl core::fmt::Debug for Sha384Hasher {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Sha384Hasher").finish_non_exhaustive()
    }
}

/// Incremental SHA-512 hasher using O(1) RAM.
///
/// # Examples
///
/// ```
/// use orion_crypto::Sha512Hasher;
///
/// let mut hasher = Sha512Hasher::new();
/// hasher.update(b"abc");
/// let digest = hasher.finalize();
/// assert_eq!(digest[0], 0xdd);
/// ```
#[derive(Clone, Copy)]
pub struct Sha512Hasher {
    core: Sha512Core,
}

impl Sha512Hasher {
    /// Creates a new SHA-512 hasher initialized to the standard IV.
    pub const fn new() -> Self {
        Self {
            core: Sha512Core::new(SHA512_IV),
        }
    }

    /// Feeds additional input bytes into the hasher.
    pub fn update(&mut self, data: &[u8]) {
        self.core.update(data);
    }

    /// Finalizes the hash and returns the 64-byte digest.
    pub fn finalize(self) -> [u8; 64] {
        let words = self.core.finalize_words();
        let mut out = [0_u8; 64];
        for (i, word) in words.iter().enumerate() {
            out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

impl Default for Sha512Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl core::fmt::Debug for Sha512Hasher {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Sha512Hasher").finish_non_exhaustive()
    }
}

/// Computes `SHA-384(data)` in one shot.
///
/// # Examples
///
/// ```
/// use orion_crypto::sha384;
///
/// assert_eq!(sha384(b"abc").len(), 48);
/// ```
pub fn sha384(data: &[u8]) -> [u8; 48] {
    let mut hasher = Sha384Hasher::new();
    hasher.update(data);
    hasher.finalize()
}

/// Computes `SHA-512(data)` in one shot.
///
/// # Examples
///
/// ```
/// use orion_crypto::sha512;
///
/// assert_eq!(sha512(b"abc").len(), 64);
/// ```
pub fn sha512(data: &[u8]) -> [u8; 64] {
    let mut hasher = Sha512Hasher::new();
    hasher.update(data);
    hasher.finalize()
}
