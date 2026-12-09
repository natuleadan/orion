//! FIPS 205 WOTS+, XMSS, hypertree and FORS over one parameterized engine.

use crate::slh_params::{
    FORS_PRF, FORS_ROOTS, FORS_TREE, TREE, WOTS_HASH, WOTS_PK, WOTS_PRF,
};
use crate::zeroize::Zeroing;
use crate::shake::shake256_once;

use crate::slh_params::{
    Adrs, SlhParams, base_2b, get, hash_sha256, hash_sha512, h_msg_sha256,
    h_msg_sha512, key_pair, prf_msg_sha256, prf_msg_sha512, set_height, set_index, set_key_pair,
    set_layer, set_tree, set_type, to_byte, to_int,
};

/// Maximum byte width of any hash value.
const MAX_N: usize = 32;

/// One hash output buffer; only the first `n` bytes are significant.
type Hash = Zeroing<[u8; MAX_N]>;

fn truncate(value: &[u8]) -> Hash {
    let mut out = Zeroing([0_u8; MAX_N]);
    out.copy_from_slice(&value[..MAX_N]);
    out
}

/// `F`, `H` and `T_l` share one address-hash primitive.
#[expect(clippy::fn_params_excessive_bools, reason = "tall selects SHA-512 for H/T")]
#[must_use]
fn address_hash(params: SlhParams, pk_seed: &[u8], adrs: &Adrs, message: &[u8], tall: bool) -> Hash {
    if params.shake {
        let mut input = [0_u8; MAX_N + 32 + MAX_N * 67];
        let mut at = 0;
        input[..params.n].copy_from_slice(&pk_seed[..params.n]);
        at += params.n;
        input[at..at + 32].copy_from_slice(adrs);
        at += 32;
        input[at..at + message.len()].copy_from_slice(message);
        let mut out = [0_u8; 64];
        shake256_once(&input[..at + message.len()], &mut out);
        truncate(&out)
    } else if tall && params.n > 16 {
        truncate(&hash_sha512(pk_seed, params.n, adrs, message))
    } else {
        truncate(&hash_sha256(pk_seed, params.n, adrs, message))
    }
}

/// `PRF` for WOTS+/FORS secret values.
fn prf(params: SlhParams, pk_seed: &[u8], sk_seed: &[u8], adrs: &Adrs) -> Hash {
    if params.shake {
        let mut input = [0_u8; MAX_N + 32 + MAX_N];
        let mut at = 0;
        input[..params.n].copy_from_slice(&pk_seed[..params.n]);
        at += params.n;
        input[at..at + 32].copy_from_slice(adrs);
        at += 32;
        input[at..at + params.n].copy_from_slice(&sk_seed[..params.n]);
        let mut out = [0_u8; 64];
        shake256_once(&input[..at + params.n], &mut out);
        truncate(&out)
    } else {
        truncate(&hash_sha256(pk_seed, params.n, adrs, sk_seed))
    }
}

/// `chain(X, i, s)` from FIPS 205 algorithm 5.
fn chain(params: SlhParams, pk_seed: &[u8], adrs: &mut Adrs, mut value: Hash, start: usize, steps: usize) -> Hash {
    for index in start..start + steps {
        set_index(adrs, u32::try_from(index).unwrap_or(0));
        value = address_hash(params, pk_seed, adrs, &value[..params.n], false);
    }
    value
}

/// WOTS+ public key from a seed (algorithm 6).
fn wots_pk_gen(params: SlhParams, sk_seed: &[u8], pk_seed: &[u8], adrs: &Adrs) -> Hash {
    let mut sk_adrs = *adrs;
    set_type(&mut sk_adrs, WOTS_PRF);
    set_key_pair(&mut sk_adrs, key_pair(adrs));
    let mut working = *adrs;
    let mut values = Zeroing([0_u8; MAX_N * 67]);
    for index in 0..params.len() {
        set_height(&mut sk_adrs, u32::try_from(index).unwrap_or(0));
        let secret = prf(params, pk_seed, sk_seed, &sk_adrs);
        set_height(&mut working, u32::try_from(index).unwrap_or(0));
        let end = chain(params, pk_seed, &mut working, secret, 0, 15);
        values[index * params.n..(index + 1) * params.n].copy_from_slice(&end[..params.n]);
    }
    let mut pk_adrs = *adrs;
    set_type(&mut pk_adrs, WOTS_PK);
    set_key_pair(&mut pk_adrs, key_pair(adrs));
    address_hash(params, pk_seed, &pk_adrs, &values[..params.len() * params.n], true)
}

/// WOTS+ base-`w` message plus checksum.
fn wots_digits(params: SlhParams, message: &[u8]) -> [u32; 67] {
    let mut digits = [0_u32; 67];
    let len1 = 2 * params.n;
    let mut sum = 0_u32;
    for (index, digit) in digits.iter_mut().enumerate().take(len1) {
        let half = if index % 2 == 0 { 4 } else { 0 };
        *digit = u32::from(message[index / 2] >> half) & 15;
        sum += 15 - *digit;
    }
    let shifted = sum << 4;
    let checksum = to_byte(u64::from(shifted), 2);
    let tail = base_2b(&checksum, 4, 3);
    digits[len1..len1 + 3].copy_from_slice(&tail[..3]);
    digits
}

/// WOTS+ signature (algorithm 7).
fn wots_sign(params: SlhParams, sk_seed: &[u8], pk_seed: &[u8], adrs: &Adrs, message: &[u8], out: &mut [u8]) {
    let digits = wots_digits(params, message);
    let mut sk_adrs = *adrs;
    set_type(&mut sk_adrs, WOTS_PRF);
    set_key_pair(&mut sk_adrs, key_pair(adrs));
    let mut working = *adrs;
    for (index, digit) in digits.iter().take(params.len()).enumerate() {
        set_height(&mut sk_adrs, u32::try_from(index).unwrap_or(0));
        let secret = prf(params, pk_seed, sk_seed, &sk_adrs);
        set_height(&mut working, u32::try_from(index).unwrap_or(0));
        let steps = usize::try_from(*digit).unwrap_or(0);
        let value = chain(params, pk_seed, &mut working, secret, 0, steps);
        let at = index * params.n;
        out[at..at + params.n].copy_from_slice(&value[..params.n]);
    }
}

/// WOTS+ public key recovered from a signature (algorithm 8).
fn wots_pk_from_sig(params: SlhParams, sig: &[u8], message: &[u8], pk_seed: &[u8], adrs: &Adrs) -> Hash {
    let digits = wots_digits(params, message);
    let mut working = *adrs;
    let mut values = Zeroing([0_u8; MAX_N * 67]);
    for (index, digit) in digits.iter().take(params.len()).enumerate() {
        let start = index * params.n;
        let mut value = Zeroing([0_u8; MAX_N]);
        value[..params.n].copy_from_slice(&sig[start..start + params.n]);
        set_height(&mut working, u32::try_from(index).unwrap_or(0));
        let steps = usize::try_from(*digit).unwrap_or(0);
        let count = 15 - steps;
        let end = chain(params, pk_seed, &mut working, value, steps, count);
        values[start..start + params.n].copy_from_slice(&end[..params.n]);
    }
    let mut pk_adrs = *adrs;
    set_type(&mut pk_adrs, WOTS_PK);
    set_key_pair(&mut pk_adrs, key_pair(adrs));
    address_hash(params, pk_seed, &pk_adrs, &values[..params.len() * params.n], true)
}

/// XMSS Merkle node (algorithm 9).
fn xmss_node(params: SlhParams, sk_seed: &[u8], index: u32, height: u32, pk_seed: &[u8], adrs: &mut Adrs) -> Hash {
    if height == 0 {
        set_type(adrs, WOTS_HASH);
        set_key_pair(adrs, index);
        return wots_pk_gen(params, sk_seed, pk_seed, adrs);
    }
    let left = xmss_node(params, sk_seed, 2 * index, height - 1, pk_seed, adrs);
    let right = xmss_node(params, sk_seed, 2 * index + 1, height - 1, pk_seed, adrs);
    set_type(adrs, TREE);
    set_height(adrs, height);
    set_index(adrs, index);
    let mut pair = [0_u8; MAX_N * 2];
    pair[..params.n].copy_from_slice(&left[..params.n]);
    pair[params.n..2 * params.n].copy_from_slice(&right[..params.n]);
    address_hash(params, pk_seed, adrs, &pair[..2 * params.n], true)
}

/// XMSS signature: WOTS+ signature followed by `h'` siblings (algorithm 10).
fn xmss_sign(params: SlhParams, sk_seed: &[u8], leaf: u32, pk_seed: &[u8], adrs: &mut Adrs, message: &[u8], out: &mut [u8]) {
    let wots_len = params.wots_bytes();
    for level in 0..params.hp {
        let sibling = (leaf >> level) ^ 1;
        let node = xmss_node(params, sk_seed, sibling, level, pk_seed, adrs);
        let at = wots_len + usize::try_from(level).unwrap_or(0) * params.n;
        out[at..at + params.n].copy_from_slice(&node[..params.n]);
    }
    set_type(adrs, WOTS_HASH);
    set_key_pair(adrs, leaf);
    wots_sign(params, sk_seed, pk_seed, adrs, message, &mut out[..wots_len]);
}

/// XMSS root recovered from a signature (algorithm 11).
fn xmss_pk_from_sig(params: SlhParams, leaf: u32, sig: &[u8], message: &[u8], pk_seed: &[u8], adrs: &mut Adrs) -> Hash {
    let wots_len = params.wots_bytes();
    set_type(adrs, WOTS_HASH);
    set_key_pair(adrs, leaf);
    let mut node = wots_pk_from_sig(params, &sig[..wots_len], message, pk_seed, adrs);
    set_type(adrs, TREE);
    set_index(adrs, leaf);
    for level in 0..params.hp {
        set_height(adrs, level + 1);
        let auth_at = wots_len + usize::try_from(level).unwrap_or(0) * params.n;
        let mut pair = [0_u8; MAX_N * 2];
        let on_path = leaf >> level;
        if on_path & 1 == 0 {
            set_index(adrs, on_path / 2);
            pair[..params.n].copy_from_slice(&node[..params.n]);
            pair[params.n..2 * params.n].copy_from_slice(&sig[auth_at..auth_at + params.n]);
        } else {
            set_index(adrs, (on_path - 1) / 2);
            pair[..params.n].copy_from_slice(&sig[auth_at..auth_at + params.n]);
            pair[params.n..2 * params.n].copy_from_slice(&node[..params.n]);
        }
        node = address_hash(params, pk_seed, adrs, &pair[..2 * params.n], true);
    }
    node
}

/// Deterministic key generation (algorithm 18).
pub(crate) fn keygen(
    params: SlhParams,
    sk_seed: &[u8],
    sk_prf: &[u8],
    pk_seed: &[u8],
) -> ([u8; 128], Zeroing<[u8; 128]>) {
    let mut adrs = [0_u8; 32];
    set_layer(&mut adrs, params.d - 1);
    let root = xmss_node(params, sk_seed, 0, params.hp, pk_seed, &mut adrs);
    let mut public = [0_u8; 128];
    public[..params.n].copy_from_slice(&pk_seed[..params.n]);
    public[params.n..2 * params.n].copy_from_slice(&root[..params.n]);
    let mut secret = Zeroing([0_u8; 128]);
    secret[..params.n].copy_from_slice(&sk_seed[..params.n]);
    secret[params.n..2 * params.n].copy_from_slice(&sk_prf[..params.n]);
    secret[2 * params.n..4 * params.n].copy_from_slice(&public[..2 * params.n]);
    (public, secret)
}

/// FORS secret value (algorithm 14).
fn fors_sk(params: SlhParams, sk_seed: &[u8], pk_seed: &[u8], adrs: &Adrs, index: usize) -> Hash {
    let mut sk_adrs = *adrs;
    set_type(&mut sk_adrs, FORS_PRF);
    set_key_pair(&mut sk_adrs, key_pair(adrs));
    set_index(&mut sk_adrs, u32::try_from(index).unwrap_or(0));
    prf(params, pk_seed, sk_seed, &sk_adrs)
}

/// FORS Merkle node (algorithm 15).
fn fors_node(params: SlhParams, sk_seed: &[u8], index: usize, height: u32, pk_seed: &[u8], adrs: &mut Adrs) -> Hash {
    if height == 0 {
        let secret = fors_sk(params, sk_seed, pk_seed, adrs, index);
        set_height(adrs, 0);
        set_index(adrs, u32::try_from(index).unwrap_or(0));
        return address_hash(params, pk_seed, adrs, &secret[..params.n], false);
    }
    let left = fors_node(params, sk_seed, 2 * index, height - 1, pk_seed, adrs);
    let right = fors_node(params, sk_seed, 2 * index + 1, height - 1, pk_seed, adrs);
    set_height(adrs, height);
    set_index(adrs, u32::try_from(index).unwrap_or(0));
    let mut pair = [0_u8; MAX_N * 2];
    pair[..params.n].copy_from_slice(&left[..params.n]);
    pair[params.n..2 * params.n].copy_from_slice(&right[..params.n]);
    address_hash(params, pk_seed, adrs, &pair[..2 * params.n], true)
}

/// FORS signature (algorithm 16).
fn fors_sign(params: SlhParams, sk_seed: &[u8], pk_seed: &[u8], adrs: &mut Adrs, digest: &[u8], out: &mut [u8]) {
    let indices = base_2b(digest, params.a, params.k);
    let tree_size = 1_usize << params.a;
    for (tree, index_value) in indices.iter().take(params.k).enumerate() {
        let index = usize::try_from(*index_value).unwrap_or(0);
        let secret = fors_sk(params, sk_seed, pk_seed, adrs, tree * tree_size + index);
        let at = tree * (usize::try_from(params.a).unwrap_or(0) + 1) * params.n;
        out[at..at + params.n].copy_from_slice(&secret[..params.n]);
        for level in 0..params.a {
            let sibling = (index >> level) ^ 1;
            let node = fors_node(
                params,
                sk_seed,
                tree * (tree_size >> level) + sibling,
                level,
                pk_seed,
                &mut *adrs,
            );
            let sibling_at = at + (usize::try_from(level).unwrap_or(0) + 1) * params.n;
            out[sibling_at..sibling_at + params.n].copy_from_slice(&node[..params.n]);
        }
    }
}

/// FORS public key recovered from its signature (algorithm 17).
fn fors_pk_from_sig(params: SlhParams, sig: &[u8], digest: &[u8], pk_seed: &[u8], adrs: &Adrs) -> Hash {
    let indices = base_2b(digest, params.a, params.k);
    let mut roots = Zeroing([0_u8; MAX_N * 64]);
    let mut working = *adrs;
    for (tree, index_value) in indices.iter().take(params.k).enumerate() {
        let index = usize::try_from(*index_value).unwrap_or(0);
        let at = tree * (usize::try_from(params.a).unwrap_or(0) + 1) * params.n;
        let mut secret = Zeroing([0_u8; MAX_N]);
        secret[..params.n].copy_from_slice(&sig[at..at + params.n]);
        set_height(&mut working, 0);
        set_index(&mut working, u32::try_from(index + ((1_usize << params.a) * tree)).unwrap_or(0));
        let mut node = address_hash(params, pk_seed, &working, &secret[..params.n], false);
        for level in 0..params.a {
            set_height(&mut working, level + 1);
            let auth_at = at + (usize::try_from(level).unwrap_or(0) + 1) * params.n;
            let mut pair = [0_u8; MAX_N * 2];
            let current = get(&working, 28, 4);
            if (index >> level) & 1 == 0 {
                set_index(&mut working, u32::try_from(current / 2).unwrap_or(0));
                pair[..params.n].copy_from_slice(&node[..params.n]);
                pair[params.n..2 * params.n].copy_from_slice(&sig[auth_at..auth_at + params.n]);
            } else {
                set_index(&mut working, u32::try_from((current - 1) / 2).unwrap_or(0));
                pair[..params.n].copy_from_slice(&sig[auth_at..auth_at + params.n]);
                pair[params.n..2 * params.n].copy_from_slice(&node[..params.n]);
            }
            node = address_hash(params, pk_seed, &working, &pair[..2 * params.n], true);
        }
        roots[tree * params.n..(tree + 1) * params.n].copy_from_slice(&node[..params.n]);
    }
    let mut pk_adrs = *adrs;
    set_type(&mut pk_adrs, FORS_ROOTS);
    set_key_pair(&mut pk_adrs, key_pair(adrs));
    address_hash(params, pk_seed, &pk_adrs, &roots[..params.k * params.n], true)
}

/// Hypertree signature (algorithm 12).
fn ht_sign(
    params: SlhParams,
    message: &[u8],
    sk_seed: &[u8],
    pk_seed: &[u8],
    mut tree: u64,
    mut leaf: u32,
    out: &mut [u8],
) {
    let xmss_len = params.xmss_bytes();
    let mut adrs = [0_u8; 32];
    set_tree(&mut adrs, tree);
    xmss_sign(params, sk_seed, leaf, pk_seed, &mut adrs, message, &mut out[..xmss_len]);
    let mut root = xmss_pk_from_sig(params, leaf, &out[..xmss_len], message, pk_seed, &mut adrs);
    for layer in 1..params.d {
        leaf = u32::try_from(tree & ((1_u64 << params.hp) - 1)).unwrap_or(0);
        tree >>= params.hp;
        set_layer(&mut adrs, layer);
        set_tree(&mut adrs, tree);
        let at = usize::try_from(layer).unwrap_or(0) * xmss_len;
        xmss_sign(params, sk_seed, leaf, pk_seed, &mut adrs, &root[..params.n], &mut out[at..at + xmss_len]);
        if layer < params.d - 1 {
            root = xmss_pk_from_sig(params, leaf, &out[at..at + xmss_len], &root[..params.n], pk_seed, &mut adrs);
        }
    }
}

/// Hypertree verification (algorithm 13).
fn ht_verify(
    params: SlhParams,
    message: &[u8],
    sig: &[u8],
    pk_seed: &[u8],
    mut tree: u64,
    mut leaf: u32,
    root: &[u8],
) -> bool {
    let xmss_len = params.xmss_bytes();
    let mut adrs = [0_u8; 32];
    set_tree(&mut adrs, tree);
    let mut node = xmss_pk_from_sig(params, leaf, &sig[..xmss_len], message, pk_seed, &mut adrs);
    for layer in 1..params.d {
        leaf = u32::try_from(tree & ((1_u64 << params.hp) - 1)).unwrap_or(0);
        tree >>= params.hp;
        set_layer(&mut adrs, layer);
        set_tree(&mut adrs, tree);
        let at = usize::try_from(layer).unwrap_or(0) * xmss_len;
        node = xmss_pk_from_sig(params, leaf, &sig[at..at + xmss_len], &node[..params.n], pk_seed, &mut adrs);
    }
    node[..params.n] == root[..params.n]
}

/// `PRF_msg` for the selected parameter set.
fn prf_msg(params: SlhParams, sk_prf: &[u8], opt_rand: &[u8], message: &[u8]) -> Hash {
    if params.shake {
        let mut input = [0_u8; 32 + 32 + 8192];
        let mut at = 0;
        input[..params.n].copy_from_slice(&sk_prf[..params.n]);
        at += params.n;
        input[at..at + params.n].copy_from_slice(&opt_rand[..params.n]);
        at += params.n;
        input[at..at + message.len()].copy_from_slice(message);
        let mut out = [0_u8; 64];
        shake256_once(&input[..at + message.len()], &mut out);
        truncate(&out)
    } else if params.n == 16 {
        truncate(&prf_msg_sha256(sk_prf, opt_rand, message))
    } else {
        truncate(&prf_msg_sha512(sk_prf, opt_rand, message))
    }
}

/// Randomized message digest (algorithm 19/20 lines 5-8).
fn message_digest(params: SlhParams, r: &[u8], pk_seed: &[u8], pk_root: &[u8], message: &[u8]) -> [u8; 64] {
    if params.shake {
        let mut input = [0_u8; MAX_N + MAX_N + MAX_N + 8192];
        let mut at = 0;
        for part in [&r[..params.n], &pk_seed[..params.n], &pk_root[..params.n], message] {
            input[at..at + part.len()].copy_from_slice(part);
            at += part.len();
        }
        let mut out = [0_u8; 64];
        shake256_once(&input[..at], &mut out);
        out
    } else if params.n == 16 {
        h_msg_sha256(&r[..params.n], pk_seed, pk_root, message, params.m)
    } else {
        h_msg_sha512(&r[..params.n], pk_seed, pk_root, message, params.m)
    }
}

/// Digest slices selecting the FORS key and message digest.
fn digest_indices(params: SlhParams, digest: &[u8]) -> (usize, u64, u32) {
    let m1 = (params.k * usize::try_from(params.a).unwrap_or(0)).div_ceil(8);
    let tree_bits = params.h - params.h / params.d;
    let leaf_bits = params.h / params.d;
    let m2 = usize::try_from(tree_bits.div_ceil(8)).unwrap_or(0);
    let m3 = usize::try_from(leaf_bits.div_ceil(8)).unwrap_or(0);
    let tree_mask = if tree_bits >= 64 { u64::MAX } else { (1_u64 << tree_bits) - 1 };
    let leaf_mask = if leaf_bits >= 64 { u64::MAX } else { (1_u64 << leaf_bits) - 1 };
    let tree = to_int(&digest[m1..m1 + m2]) & tree_mask;
    let leaf = u32::try_from(to_int(&digest[m1 + m2..m1 + m2 + m3]) & leaf_mask).unwrap_or(0);
    (m1, tree, leaf)
}

/// Deterministic SLH-DSA signature (algorithm 19).
pub(crate) fn sign(params: SlhParams, secret: &[u8], message: &[u8], out: &mut [u8]) {
    sign_with_opt_rand(params, secret, message, &secret[2 * params.n..3 * params.n], out);
}

/// SLH-DSA signature with an explicit randomization input (algorithm 19).
pub(crate) fn sign_with_opt_rand(
    params: SlhParams,
    secret: &[u8],
    message: &[u8],
    opt_rand: &[u8],
    out: &mut [u8],
) {
    let sk_seed = &secret[..params.n];
    let sk_prf = &secret[params.n..2 * params.n];
    let pk_seed = &secret[2 * params.n..3 * params.n];
    let pk_root = &secret[3 * params.n..4 * params.n];
    let randomizer = prf_msg(params, sk_prf, opt_rand, message);
    out[..params.n].copy_from_slice(&randomizer[..params.n]);
    let digest = message_digest(params, &randomizer[..params.n], pk_seed, pk_root, message);
    let (m1, tree, leaf) = digest_indices(params, &digest);
    let mut adrs = [0_u8; 32];
    set_tree(&mut adrs, tree);
    set_type(&mut adrs, FORS_TREE);
    set_key_pair(&mut adrs, leaf);
    let fors_len = params.fors_bytes();
    let fors_at = params.n;
    fors_sign(params, sk_seed, pk_seed, &mut adrs, &digest[..m1], &mut out[fors_at..fors_at + fors_len]);
    let pk_fors = fors_pk_from_sig(params, &out[fors_at..fors_at + fors_len], &digest[..m1], pk_seed, &adrs);
    let ht_at = fors_at + fors_len;
    ht_sign(params, &pk_fors[..params.n], sk_seed, pk_seed, tree, leaf, &mut out[ht_at..]);
}

/// SLH-DSA verification (algorithm 20).
pub(crate) fn verify(params: SlhParams, public: &[u8], message: &[u8], sig: &[u8]) -> bool {
    if public.len() != params.pk_bytes() || sig.len() != params.sig_bytes() {
        return false;
    }
    let pk_seed = &public[..params.n];
    let pk_root = &public[params.n..2 * params.n];
    let digest = message_digest(params, &sig[..params.n], pk_seed, pk_root, message);
    let (m1, tree, leaf) = digest_indices(params, &digest);
    let mut adrs = [0_u8; 32];
    set_tree(&mut adrs, tree);
    set_type(&mut adrs, FORS_TREE);
    set_key_pair(&mut adrs, leaf);
    let fors_len = params.fors_bytes();
    let pk_fors = fors_pk_from_sig(params, &sig[params.n..params.n + fors_len], &digest[..m1], pk_seed, &adrs);
    ht_verify(params, &pk_fors[..params.n], &sig[params.n + fors_len..], pk_seed, tree, leaf, pk_root)
}

#[cfg(test)]
mod tests {
    #[test]
    fn keygen_secret_is_guarded() {
        let (_public, secret) = super::keygen(
            crate::slh_params::SHA2_128F,
            &[1_u8; 16],
            &[2_u8; 16],
            &[3_u8; 16],
        );
        let guarded: crate::zeroize::Zeroing<[u8; 128]> = secret;
        assert!(guarded.iter().any(|byte| *byte != 0), "secret material present");
    }
}
