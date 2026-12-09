//! Generic byte-level ML-KEM core shared by all three parameter sets.

use crate::k_pke::{
    MAX_CT, MAX_DK, MAX_EK, T_BYTES, decode_public, decode_vector, decrypt_inner, encrypt_inner,
    keygen, rho_of, transposed,
};
use crate::kem::MlKemParams;
use crate::shake::{Shake256, sha3_256, sha3_512};
use crate::zeroize::Zeroing;

/// Derives `(rho, sigma)` from the key-generation seed and level rank.
pub(crate) fn expand_seed<P: MlKemParams>(dkoi: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mut input = [0_u8; 33];
    input[..32].copy_from_slice(dkoi);
    input[32] = u8::try_from(P::K).unwrap_or(0);
    let hashed = sha3_512(&input);
    let mut rho = [0_u8; 32];
    let mut sigma = [0_u8; 32];
    rho.copy_from_slice(&hashed[..32]);
    sigma.copy_from_slice(&hashed[32..]);
    (rho, sigma)
}

/// Generic key generation for every ML-KEM level.
pub(crate) fn keygen_bytes<P: MlKemParams>(
    dkoi: &[u8; 32],
    zed: &[u8; 32],
) -> ([u8; MAX_EK], [u8; MAX_DK]) {
    let (rho, sigma) = expand_seed::<P>(dkoi);
    let (public_hat, secret_hat) = keygen::<P>(&rho, &sigma);
    let mut encap = [0_u8; MAX_EK];
    for (chunk, poly) in encap[..P::PUBLIC_PREFIX].chunks_mut(T_BYTES).zip(public_hat.iter().take(P::K)) {
        chunk.copy_from_slice(crate::compress::byte_encode(poly.as_array(), 12).as_slice());
    }
    encap[P::PUBLIC_PREFIX..P::PUBLIC_PREFIX + 32].copy_from_slice(&rho);
    let mut decap = [0_u8; MAX_DK];
    let prefix = P::SECRET_PREFIX;
    for (chunk, poly) in decap[..prefix].chunks_mut(T_BYTES).zip(secret_hat.iter().take(P::K)) {
        chunk.copy_from_slice(crate::compress::byte_encode(poly.as_array(), 12).as_slice());
    }
    let at = prefix + P::ENCAPSULATION_KEY_LEN;
    decap[prefix..at].copy_from_slice(&encap[..P::ENCAPSULATION_KEY_LEN]);
    decap[at..at + 32].copy_from_slice(&sha3_256(&encap[..P::ENCAPSULATION_KEY_LEN]));
    decap[at + 32..at + 64].copy_from_slice(zed);
    (encap, decap)
}

/// Generic deterministic encapsulation (K-PKE plus implicit rejection FO).
pub(crate) fn encaps_bytes<P: MlKemParams>(
    ek: &[u8],
    message: &[u8; 32],
) -> ([u8; MAX_CT], [u8; 32]) {
    encaps_with_hash::<P>(ek, message, &sha3_256(ek))
}

/// Encapsulation core with an explicit public-key hash (used on decapsulation).
pub(crate) fn encaps_with_hash<P: MlKemParams>(
    ek: &[u8],
    message: &[u8; 32],
    hashed_ek: &[u8; 32],
) -> ([u8; MAX_CT], [u8; 32]) {
    let public_hat = decode_public::<P>(ek);
    let mut preimage = [0_u8; 64];
    preimage[..32].copy_from_slice(message);
    preimage[32..].copy_from_slice(hashed_ek);
    let hashed = sha3_512(&preimage);
    let mut key_bar = [0_u8; 32];
    let mut coins = [0_u8; 32];
    key_bar.copy_from_slice(&hashed[..32]);
    coins.copy_from_slice(&hashed[32..]);
    let (ciphertext, _) = encrypt_inner::<P>(
        &transposed::<P>(&rho_of::<P>(ek)),
        &public_hat,
        message,
        &coins,
    );
    (ciphertext, key_bar)
}

/// Generic decapsulation with implicit rejection.
pub(crate) fn decaps_bytes<P: MlKemParams>(dk: &[u8], ciphertext: &[u8]) -> [u8; 32] {
    let prefix = P::SECRET_PREFIX;
    let mut secret_hat_encoded = Zeroing([0_u8; 1536]);
    secret_hat_encoded[..prefix].copy_from_slice(&dk[..prefix]);
    let at = prefix + P::ENCAPSULATION_KEY_LEN;
    let ek = &dk[prefix..at];
    let mut hashed_ek = Zeroing([0_u8; 32]);
    hashed_ek.copy_from_slice(&dk[at..at + 32]);
    let mut zed = Zeroing([0_u8; 32]);
    zed.copy_from_slice(&dk[at + 32..]);
    let secret_hat = decode_vector(&secret_hat_encoded[..prefix], P::K);
    let message = Zeroing(decrypt_inner::<P>(&secret_hat, ciphertext));
    let (ciphertext_bytes, key_bar) = encaps_with_hash::<P>(ek, &message, &hashed_ek);
    let mut key_bar = Zeroing(key_bar);
    let mut diff = 0_u8;
    for (left, right) in ciphertext.iter().zip(ciphertext_bytes.iter()) {
        diff |= left ^ right;
    }
    let mut sponge = Shake256::new();
    sponge.absorb(&zed[..]);
    sponge.absorb(ciphertext);
    let mut rejected = Zeroing([0_u8; 32]);
    sponge.squeeze(&mut rejected[..]);
    let nonzero = (diff | diff.wrapping_neg()) >> 7;
    let mask = nonzero.wrapping_sub(1);
    for slot in 0..32 {
        key_bar[slot] = (key_bar[slot] & mask) | (rejected[slot] & !mask);
    }
    key_bar.0
}
