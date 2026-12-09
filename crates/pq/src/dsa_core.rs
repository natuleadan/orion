//! ML-DSA-65 key generation, signing and verification internals.
//!
//! The three routines below are the FIPS 204 internal algorithms with the
//! ML-DSA-65 parameter set. They operate on encoded keys and signatures only,
//! so the public wrapper can stay a thin adapter over the generic plug.

use crate::zeroize::Zeroing;

#[cfg(any(test, feature = "test-util"))]
use core::sync::atomic::{AtomicUsize, Ordering};

/// Number of rejected signing attempts observed since the last reset.
#[cfg(any(test, feature = "test-util"))]
pub static SIGN_RETRIES: AtomicUsize = AtomicUsize::new(0);

/// Number of attempts the next signing call deliberately rejects.
#[cfg(any(test, feature = "test-util"))]
pub static FORCE_REJECT_ATTEMPTS: AtomicUsize = AtomicUsize::new(0);

/// Clears the retry counters used by deterministic test instrumentation.
#[cfg(any(test, feature = "test-util"))]
pub fn reset_sign_retries() {
    SIGN_RETRIES.store(0, Ordering::SeqCst);
    FORCE_REJECT_ATTEMPTS.store(0, Ordering::SeqCst);
}

/// Returns the number of rejected signing attempts observed.
#[cfg(any(test, feature = "test-util"))]
#[must_use]
pub fn sign_retries() -> usize {
    SIGN_RETRIES.load(Ordering::SeqCst)
}


use crate::dsa_encode::{
    PK_LEN, SIG_LEN, SK_LEN, pk_decode, pk_encode, sig_decode, sig_encode, sk_decode,
    sk_encode, w1_encode,
};
use crate::dsa_ntt::Q;
use crate::dsa_poly::{DsaPoly, NttDsaPoly};
use crate::dsa_round::{GAMMA2, high_bits, low_bits, make_hint, power2round, use_hint};
use crate::dsa_sample::{
    GAMMA1, K, L, expand_a, expand_mask, expand_s, sample_in_ball,
};
use crate::shake::Shake256;

/// Secret coefficient bound times the challenge weight (`beta`).
const BETA: i32 = 196;
/// Highest accepted response magnitude (`gamma1 - beta`).
const RESPONSE_BOUND: i32 = GAMMA1 - BETA;
/// Highest accepted low-bit magnitude (`gamma2 - beta`).
const LOW_BOUND: i32 = GAMMA2 - BETA;
/// Loop counter step after each signing attempt (`l`).
const COUNTER_STEP: u16 = 5;
/// Full 16-bit counter space from FIPS 204 algorithm 7.
const MAX_COUNTER: u32 = 1 << 16;

/// SHAKE256 with arbitrary absorbed input and output lengths.
fn hash(input: &[u8], out: &mut [u8]) {
    let mut sponge = Shake256::new();
    sponge.absorb(input);
    sponge.squeeze(out);
}

/// Absolute value of the centered representative modulo `q`.
pub(crate) fn centered_abs(value: i32) -> i32 {
    let plain = value.rem_euclid(Q);
    plain.min(Q - plain)
}

/// Multiplies an NTT-domain matrix by an NTT-domain vector.
fn matrix_vector(matrix: &[[NttDsaPoly; L]; K], vector: &[NttDsaPoly; L]) -> [NttDsaPoly; K] {
    let mut out = [NttDsaPoly::zero(); K];
    for row in 0..K {
        let mut accumulation = NttDsaPoly::zero();
        for column in 0..L {
            accumulation = accumulation.add(&matrix[row][column].pointwise(&vector[column]));
        }
        out[row] = accumulation;
    }
    out
}

/// Transforms a vector of polynomials into the NTT domain.
fn to_ntt<const N: usize>(vector: &[DsaPoly; N]) -> [NttDsaPoly; N] {
    let mut out = [NttDsaPoly::zero(); N];
    for (slot, poly) in out.iter_mut().zip(vector) {
        *slot = poly.ntt();
    }
    out
}

/// Transforms a vector of NTT-domain polynomials back to standard order.
fn from_ntt<const N: usize>(vector: &[NttDsaPoly; N]) -> [DsaPoly; N] {
    let mut out = [DsaPoly::zero(); N];
    for (slot, poly) in out.iter_mut().zip(vector) {
        *slot = poly.inv_ntt();
    }
    out
}

/// Applies `high_bits` componentwise.
fn high_vector(vector: &[DsaPoly; K]) -> [DsaPoly; K] {
    let mut out = [DsaPoly::zero(); K];
    for (slot, poly) in out.iter_mut().zip(vector) {
        let mut coefficients = [0_i32; 256];
        for (position, value) in poly.as_array().iter().enumerate() {
            coefficients[position] = high_bits(*value);
        }
        *slot = DsaPoly::from_coefficients(coefficients);
    }
    out
}

/// Applies `low_bits` componentwise.
fn low_vector(vector: &[DsaPoly; K]) -> [DsaPoly; K] {
    let mut out = [DsaPoly::zero(); K];
    for (slot, poly) in out.iter_mut().zip(vector) {
        let mut coefficients = [0_i32; 256];
        for (position, value) in poly.as_array().iter().enumerate() {
            coefficients[position] = low_bits(*value);
        }
        *slot = DsaPoly::from_coefficients(coefficients);
    }
    out
}

/// Hashes the commitment and samples the sparse challenge.
fn challenge_for(digest: &[u8; 64], high: &[DsaPoly; K]) -> ([u8; 48], DsaPoly) {
    let encoded = w1_encode(high);
    let mut input = [0_u8; 64 + K * 128];
    input[..64].copy_from_slice(digest);
    input[64..].copy_from_slice(&encoded);
    let mut compressed = [0_u8; 48];
    hash(&input, &mut compressed);
    (compressed, sample_in_ball(&compressed))
}

/// Multiplies the challenge by each secret vector in the NTT domain.
fn challenge_product<const N: usize>(challenge_hat: &NttDsaPoly, secrets: &[NttDsaPoly; N]) -> [DsaPoly; N] {
    let mut product_hat = [NttDsaPoly::zero(); N];
    for (slot, secret) in product_hat.iter_mut().zip(secrets) {
        *slot = challenge_hat.pointwise(secret);
    }
    from_ntt(&product_hat)
}

/// Reports whether every coefficient is smaller than `bound` in absolute value.
fn within_bound<const N: usize>(vector: &[DsaPoly; N], bound: i32) -> bool {
    let mut violations = 0_i32;
    for poly in vector {
        for value in poly.as_array() {
            let delta = bound - 1 - centered_abs(*value);
            violations |= (delta >> 31) & 1;
        }
    }
    violations == 0
}

/// Generates a key pair from a 32-byte seed (FIPS 204 algorithm 6).
#[must_use]
pub(crate) fn keygen(seed: &[u8; 32]) -> ([u8; PK_LEN], [u8; SK_LEN]) {
    let mut input = Zeroing([0_u8; 34]);
    input[..32].copy_from_slice(seed);
    input[32] = u8::try_from(K).unwrap_or(0);
    input[33] = u8::try_from(L).unwrap_or(0);
    let mut expanded = Zeroing([0_u8; 128]);
    hash(&input[..], &mut expanded[..]);
    let mut rho = Zeroing([0_u8; 32]);
    rho.copy_from_slice(&expanded[..32]);
    let mut rho_prime = Zeroing([0_u8; 64]);
    rho_prime.copy_from_slice(&expanded[32..96]);
    let mut private_seed = Zeroing([0_u8; 32]);
    private_seed.copy_from_slice(&expanded[96..128]);

    let matrix = expand_a(&rho);
    let (first, second) = expand_s(&rho_prime);
    let first = Zeroing(first);
    let second = Zeroing(second);
    let first_hat = Zeroing(to_ntt(&first));
    let product = Zeroing(from_ntt(&matrix_vector(&matrix, &first_hat)));
    let mut combined = Zeroing([DsaPoly::zero(); K]);
    for (index, slot) in combined.0.iter_mut().enumerate() {
        *slot = product[index].add(&second[index]);
    }
    let mut high = [DsaPoly::zero(); K];
    let mut low = Zeroing([DsaPoly::zero(); K]);
    for (index, slot) in combined.0.iter().enumerate() {
        let mut top_coefficients = [0_i32; 256];
        let mut bottom_coefficients = [0_i32; 256];
        for (position, value) in slot.as_array().iter().enumerate() {
            let (top_part, bottom_part) = power2round(*value);
            top_coefficients[position] = top_part;
            bottom_coefficients[position] = bottom_part;
        }
        high[index] = DsaPoly::from_coefficients(top_coefficients);
        low[index] = DsaPoly::from_coefficients(bottom_coefficients);
    }

    let public = pk_encode(&rho, &high);
    let mut key_hash = [0_u8; 64];
    hash(&public, &mut key_hash);
    let secret = sk_encode(&rho, &private_seed, &key_hash, &first, &second, &low);
    (public, secret)
}

/// Computes the 64-byte message representative from a public-key hash.
fn message_hash_parts(key_hash: &[u8; 64], prefix: &[&[u8]], message: &[u8]) -> [u8; 64] {
    let mut sponge = Shake256::new();
    sponge.absorb(key_hash);
    for part in prefix {
        sponge.absorb(part);
    }
    sponge.absorb(message);
    let mut out = [0_u8; 64];
    sponge.squeeze(&mut out);
    out
}

/// Computes the internal-interface message representative (no context).
fn message_hash(key_hash: &[u8; 64], message: &[u8]) -> [u8; 64] {
    message_hash_parts(key_hash, &[], message)
}

/// Builds the centered hint vector from two coefficient arrays.
fn build_hint(offset: &DsaPoly, value: &DsaPoly) -> [u8; 256] {
    let mut hint = [0_u8; 256];
    for (index, (off, val)) in offset.as_array().iter().zip(value.as_array()).enumerate() {
        hint[index] = u8::from(make_hint(-*off, *val));
    }
    hint
}

/// Signs a formatted message (FIPS 204 algorithm 7), deterministically when
/// `randomness` is all zero.
#[must_use]
pub(crate) fn sign_internal(
    secret: &[u8; SK_LEN],
    message: &[u8],
    randomness: &[u8; 32],
) -> Option<[u8; SIG_LEN]> {
    let (_, _, key_hash, _, _, _) = sk_decode(secret);
    sign_with_digest(secret, &message_hash(&key_hash, message), randomness)
}

/// FIPS 204 `ML-DSA.Sign` with a context string (external interface).
#[must_use]
pub(crate) fn sign_external(
    secret: &[u8; SK_LEN],
    context: &[u8],
    message: &[u8],
    randomness: &[u8; 32],
) -> Option<[u8; SIG_LEN]> {
    let (_, _, key_hash, _, _, _) = sk_decode(secret);
    let digest = external_digest(&key_hash, context, message)?;
    sign_with_digest(secret, &digest, randomness)
}

/// FIPS 204 `ML-DSA.Sign` message representative with a context string.
#[must_use]
pub(crate) fn external_digest(key_hash: &[u8; 64], context: &[u8], message: &[u8]) -> Option<[u8; 64]> {
    let length = u8::try_from(context.len()).ok()?;
    Some(message_hash_parts(key_hash, &[&[0], &[length], context], message))
}

/// Signs with an explicit formatted-message digest.
fn sign_with_digest(
    secret: &[u8; SK_LEN],
    message_digest: &[u8; 64],
    randomness: &[u8; 32],
) -> Option<[u8; SIG_LEN]> {
    let (rho, private_seed, _, first, second, low) = sk_decode(secret);
    let rho = Zeroing(rho);
    let private_seed = Zeroing(private_seed);
    let first = Zeroing(first);
    let second = Zeroing(second);
    let low = Zeroing(low);
    let matrix = expand_a(&rho);
    let first_hat = Zeroing(to_ntt(&first));
    let second_hat = Zeroing(to_ntt(&second));
    let low_hat = Zeroing(to_ntt(&low));

    let mut private_input = Zeroing([0_u8; 128]);
    private_input[..32].copy_from_slice(&private_seed[..]);
    private_input[32..64].copy_from_slice(randomness);
    private_input[64..128].copy_from_slice(message_digest);
    let mut private_seed_out = Zeroing([0_u8; 64]);
    hash(&private_input[..], &mut private_seed_out[..]);

    let mut counter = 0_u32;
    while counter < MAX_COUNTER {
        #[cfg(any(test, feature = "test-util"))]
        if FORCE_REJECT_ATTEMPTS.load(Ordering::SeqCst) > 0 {
            FORCE_REJECT_ATTEMPTS.fetch_sub(1, Ordering::SeqCst);
            SIGN_RETRIES.fetch_add(1, Ordering::SeqCst);
            counter = counter.wrapping_add(u32::from(COUNTER_STEP));
            continue;
        }
        let masks = Zeroing(expand_mask(&private_seed_out, u16::try_from(counter).unwrap_or(0)));
        let commitment = Zeroing(from_ntt(&matrix_vector(&matrix, &to_ntt(&masks))));
        let (challenge_hash, challenge) = challenge_for(message_digest, &high_vector(&commitment));
        let challenge_hat = challenge.ntt();
        let challenge_first = Zeroing(challenge_product(&challenge_hat, &first_hat));
        let challenge_second = Zeroing(challenge_product(&challenge_hat, &second_hat));

        let mut response = Zeroing([DsaPoly::zero(); L]);
        for (slot, (mask, part)) in response.0.iter_mut().zip(masks.0.iter().zip(&challenge_first.0)) {
            *slot = mask.add(part);
        }
        let mut difference = Zeroing([DsaPoly::zero(); K]);
        for (slot, (part, second_part)) in difference.0.iter_mut().zip(commitment.0.iter().zip(&challenge_second.0)) {
            *slot = part.sub(second_part);
        }
        let residue = Zeroing(low_vector(&difference));
        if !within_bound(&response, RESPONSE_BOUND) || !within_bound(&residue, LOW_BOUND) {
            counter = counter.wrapping_add(u32::from(COUNTER_STEP));
            #[cfg(any(test, feature = "test-util"))]
            SIGN_RETRIES.fetch_add(1, Ordering::SeqCst);
            continue;
        }

        let challenge_low = Zeroing(challenge_product(&challenge_hat, &low_hat));
        let low_ok = within_bound(&challenge_low, GAMMA2);
        let mut hint = [[0_u8; 256]; K];
        for (index, slot) in hint.iter_mut().enumerate() {
            let shifted = difference[index].add(&challenge_low[index]);
            *slot = build_hint(&challenge_low[index], &shifted);
        }
        let ones: usize = hint.iter().flatten().filter(|flag| **flag != 0).count();
        if low_ok && ones <= 55 {
            return Some(sig_encode(&challenge_hash, &response, &hint));
        }
        counter = counter.wrapping_add(u32::from(COUNTER_STEP));
        #[cfg(any(test, feature = "test-util"))]
        SIGN_RETRIES.fetch_add(1, Ordering::SeqCst);
    }
    None
}

/// Verifies a signature (FIPS 204 algorithm 8).
#[must_use]
pub(crate) fn verify_internal(public: &[u8; PK_LEN], message: &[u8], signature: &[u8; SIG_LEN]) -> bool {
    let mut key_hash = [0_u8; 64];
    hash(public, &mut key_hash);
    verify_with_digest(public, &message_hash(&key_hash, message), signature)
}

/// Verifies with the FIPS 204 external message representative.
#[must_use]
pub(crate) fn verify_external(
    public: &[u8; PK_LEN],
    context: &[u8],
    message: &[u8],
    signature: &[u8; SIG_LEN],
) -> bool {
    let mut key_hash = [0_u8; 64];
    hash(public, &mut key_hash);
    let Some(digest) = external_digest(&key_hash, context, message) else {
        return false;
    };
    verify_with_digest(public, &digest, signature)
}

/// Verifies against an explicit message representative.
fn verify_with_digest(public: &[u8; PK_LEN], message_digest: &[u8; 64], signature: &[u8; SIG_LEN]) -> bool {
    let Some((challenge_hash, response, hint)) = sig_decode(signature) else {
        return false;
    };
    let response_ok = response.iter().all(|poly| {
        poly.as_array().iter().all(|value| centered_abs(*value) < RESPONSE_BOUND)
    });
    if !response_ok {
        return false;
    }
    let (rho, high) = pk_decode(public);
    let matrix = expand_a(&rho);
    let challenge = sample_in_ball(&challenge_hash);
    let challenge_hat = challenge.ntt();

    let mut scaled = [DsaPoly::zero(); K];
    for (index, poly) in high.iter().enumerate() {
        let mut coefficients = [0_i32; 256];
        for (position, value) in poly.as_array().iter().enumerate() {
            let product = *value * 8192;
            coefficients[position] = product.rem_euclid(Q);
        }
        scaled[index] = DsaPoly::from_coefficients(coefficients);
    }
    let mut scaled_hat = [NttDsaPoly::zero(); K];
    for (slot, poly) in scaled_hat.iter_mut().zip(&scaled) {
        *slot = challenge_hat.pointwise(&poly.ntt());
    }
    let response_hat = to_ntt(&response);
    let product_hat = matrix_vector(&matrix, &response_hat);
    let mut difference_hat = [NttDsaPoly::zero(); K];
    for (index, slot) in difference_hat.iter_mut().enumerate() {
        *slot = product_hat[index].sub(&scaled_hat[index]);
    }
    let difference = from_ntt(&difference_hat);

    let mut commitment = [DsaPoly::zero(); K];
    for (index, poly) in difference.iter().enumerate() {
        let mut coefficients = [0_i32; 256];
        for (position, value) in poly.as_array().iter().enumerate() {
            coefficients[position] = use_hint(hint[index][position], *value);
        }
        commitment[index] = DsaPoly::from_coefficients(coefficients);
    }
    let encoded = w1_encode(&commitment);
    let mut challenge_input = [0_u8; 64 + K * 128];
    challenge_input[..64].copy_from_slice(message_digest);
    challenge_input[64..].copy_from_slice(&encoded);
    let mut recomputed = [0_u8; 48];
    hash(&challenge_input, &mut recomputed);
    recomputed == challenge_hash
}

#[cfg(test)]
mod tests {
    use super::{centered_abs, keygen, sign_internal, verify_internal};

    #[test]
    fn keygen_is_deterministic_and_distinct() {
        let (pk_a, sk_a) = keygen(&[1_u8; 32]);
        assert_eq!((pk_a, sk_a), keygen(&[1_u8; 32]), "repeatable");
        assert_ne!(pk_a, keygen(&[2_u8; 32]).0, "different seed");
    }

    #[test]
    fn deterministic_signature_roundtrip_and_tamper_rejection() {
        let (public, secret) = keygen(&[7_u8; 32]);
        let message = b"sovereign post-quantum signature";
        let signature = sign_internal(&secret, message, &[0_u8; 32]).expect("signature produced");
        assert!(verify_internal(&public, message, &signature), "valid signature");
        let mut broken = signature;
        broken[0] ^= 1;
        assert!(!verify_internal(&public, message, &broken), "tampered challenge");
        assert!(!verify_internal(&public, b"other message", &signature), "wrong message");
    }

    #[test]
    fn centered_absolute_value_wraps_field() {
        assert_eq!(centered_abs(1), 1, "positive");
        assert_eq!(centered_abs(-1), 1, "negative");
        assert_eq!(centered_abs(8_380_416), 1, "field wrap");
    }
}
