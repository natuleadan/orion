//! FIPS 204 key generation, signing and verification for the extra levels.

use crate::dsa_generic::{
    MAX_CHALLENGE, MAX_K, MAX_L, MAX_PK, MAX_SIG, MAX_SK, bitlen, expand_a, expand_mask,
    expand_s, high_bits, low_bits, make_hint, sample_in_ball, use_hint,
};
use crate::dsa_ntt::Q;
use crate::dsa_poly::{DsaPoly, NttDsaPoly};
use crate::dsa_round::power2round;
use crate::shake::Shake256;
use crate::zeroize::Zeroing;

use crate::ml_dsa_levels::{
    DsaParams, pk_decode, pk_encode, sig_decode, sig_encode, sk_decode, sk_encode, w1_encode,
};

/// Hashes input with SHAKE256 into a variable-length output.
fn hash(input: &[u8], out: &mut [u8]) {
    let mut sponge = Shake256::new();
    sponge.absorb(input);
    sponge.squeeze(out);
}

/// Reports whether every coefficient is in range, without short-circuiting.
fn all_within(polys: &[DsaPoly], bound: i32) -> bool {
    let mut violations = 0_i32;
    for poly in polys {
        for value in poly.as_array() {
            violations |= ((bound - 1 - centered_abs(*value)) >> 31) & 1;
        }
    }
    violations == 0
}

/// Computes `mu = H(tr || formatted_message)`.
fn message_digest(key_hash: &[u8; 64], prefix: Option<(&[u8], &[u8])>, message: &[u8]) -> [u8; 64] {
    let mut sponge = Shake256::new();
    sponge.absorb(key_hash);
    if let Some((header, context)) = prefix {
        sponge.absorb(header);
        sponge.absorb(context);
    }
    sponge.absorb(message);
    let mut out = [0_u8; 64];
    sponge.squeeze(&mut out);
    out
}

/// Absolute value of the centered representative modulo `q`.
fn centered_abs(value: i32) -> i32 {
    let plain = value.rem_euclid(Q);
    plain.min(Q - plain)
}

/// Transforms standard polynomials into the NTT domain.
fn to_ntt<const N: usize>(vector: &[DsaPoly; N], count: usize) -> [NttDsaPoly; N] {
    let mut out = [NttDsaPoly::zero(); N];
    for (index, slot) in out.iter_mut().enumerate().take(count) {
        *slot = vector[index].ntt();
    }
    out
}

/// Transforms NTT polynomials back to standard order.
fn from_ntt<const N: usize>(vector: &[NttDsaPoly; N], count: usize) -> [DsaPoly; N] {
    let mut out = [DsaPoly::zero(); N];
    for (index, slot) in out.iter_mut().enumerate().take(count) {
        *slot = vector[index].inv_ntt();
    }
    out
}

/// Multiplies an NTT matrix by an NTT vector.
fn matrix_vector(
    matrix: &[[NttDsaPoly; MAX_L]; MAX_K],
    vector: &[NttDsaPoly; MAX_L],
    params: DsaParams,
) -> [NttDsaPoly; MAX_K] {
    let mut out = [NttDsaPoly::zero(); MAX_K];
    for row in 0..params.k {
        let mut sum = NttDsaPoly::zero();
        for column in 0..params.l {
            sum = sum.add(&matrix[row][column].pointwise(&vector[column]));
        }
        out[row] = sum;
    }
    out
}

/// Multiplies the challenge by a secret vector in the NTT domain.
fn challenge_product<const N: usize>(
    challenge: &NttDsaPoly,
    secrets: &[NttDsaPoly; N],
    count: usize,
) -> [DsaPoly; N] {
    let mut out = [DsaPoly::zero(); N];
    for index in 0..count {
        out[index] = challenge.pointwise(&secrets[index]).inv_ntt();
    }
    out
}

/// Generates a key pair from a 32-byte seed.
pub(crate) fn keygen(params: DsaParams, seed: &[u8; 32]) -> ([u8; MAX_PK], [u8; MAX_SK]) {
    let mut input = Zeroing([0_u8; 34]);
    input[..32].copy_from_slice(seed);
    input[32] = u8::try_from(params.k).unwrap_or(0);
    input[33] = u8::try_from(params.l).unwrap_or(0);
    let mut expanded = Zeroing([0_u8; 128]);
    hash(&input[..], &mut expanded[..]);
    let mut rho = Zeroing([0_u8; 32]);
    rho.copy_from_slice(&expanded[..32]);
    let mut rho_prime = Zeroing([0_u8; 64]);
    rho_prime.copy_from_slice(&expanded[32..96]);
    let mut private_seed = Zeroing([0_u8; 32]);
    private_seed.copy_from_slice(&expanded[96..128]);

    let matrix = expand_a(&rho, params.k, params.l);
    let (first, second) = expand_s(&rho_prime, params.k, params.l, params.eta);
    let first_hat = Zeroing(to_ntt(&first, params.l));
    let product = from_ntt(&matrix_vector(&matrix, &first_hat, params), params.k);
    let mut combined = Zeroing([DsaPoly::zero(); MAX_K]);
    for index in 0..params.k {
        combined[index] = product[index].add(&second[index]);
    }
    let mut high = [DsaPoly::zero(); MAX_K];
    let mut low = Zeroing([DsaPoly::zero(); MAX_K]);
    for index in 0..params.k {
        let mut top = [0_i32; 256];
        let mut bottom = [0_i32; 256];
        for (position, value) in combined[index].as_array().iter().enumerate() {
            let (a, b) = power2round(*value);
            top[position] = a;
            bottom[position] = b;
        }
        high[index] = DsaPoly::from_coefficients(top);
        low[index] = DsaPoly::from_coefficients(bottom);
    }

    let mut public = [0_u8; MAX_PK];
    let pk_len = params.pk_len();
    pk_encode(params, &rho, &high, &mut public[..pk_len]);
    let mut key_hash = [0_u8; 64];
    hash(&public[..pk_len], &mut key_hash);
    let mut secret = [0_u8; MAX_SK];
    let sk_len = params.sk_len();
    sk_encode(
        params, &rho, &private_seed, &key_hash, &first, &second, &low, &mut secret[..sk_len],
    );
    (public, secret)
}

/// High bits of a vector, coefficient by coefficient.
fn high_vector(vector: &[DsaPoly; MAX_K], params: DsaParams) -> [DsaPoly; MAX_K] {
    let mut out = [DsaPoly::zero(); MAX_K];
    for (index, slot) in out.iter_mut().enumerate().take(params.k) {
        let mut coefficients = [0_i32; 256];
        for (position, value) in vector[index].as_array().iter().enumerate() {
            coefficients[position] = high_bits(*value, params.alpha(), params.classes());
        }
        *slot = DsaPoly::from_coefficients(coefficients);
    }
    out
}

/// Low bits of a vector, coefficient by coefficient.
fn low_vector(vector: &[DsaPoly; MAX_K], params: DsaParams) -> [DsaPoly; MAX_K] {
    let mut out = [DsaPoly::zero(); MAX_K];
    for (index, slot) in out.iter_mut().enumerate().take(params.k) {
        let mut coefficients = [0_i32; 256];
        for (position, value) in vector[index].as_array().iter().enumerate() {
            coefficients[position] = low_bits(*value, params.alpha(), params.classes());
        }
        *slot = DsaPoly::from_coefficients(coefficients);
    }
    out
}

/// Signs one message with the deterministic variant.
pub(crate) fn sign(
    params: DsaParams,
    secret: &[u8],
    message: &[u8],
    context: Option<&[u8]>,
) -> Option<[u8; MAX_SIG]> {
    sign_with_rnd(params, secret, message, context, &[0_u8; 32])
}

/// Signs one message with an explicit hedging seed.
pub(crate) fn sign_with_rnd(
    params: DsaParams,
    secret: &[u8],
    message: &[u8],
    context: Option<&[u8]>,
    randomness: &[u8; 32],
) -> Option<[u8; MAX_SIG]> {
    let (rho, private_seed, key_hash, first, second, low) = sk_decode(params, secret);
    let rho = Zeroing(rho);
    let private_seed = Zeroing(private_seed);
    let first = Zeroing(first);
    let second = Zeroing(second);
    let low = Zeroing(low);
    let matrix = expand_a(&rho, params.k, params.l);
    let first_hat = Zeroing(to_ntt(&first, params.l));
    let second_hat = Zeroing(to_ntt(&second, params.k));
    let low_hat = Zeroing(to_ntt(&low, params.k));

    if context.is_some_and(|ctx| ctx.len() > 255) {
        return None;
    }
    let header = context.map(|ctx| [0_u8, u8::try_from(ctx.len()).unwrap_or(255)]);
    let prefix = header.as_ref().map(|head| (head.as_slice(), context.unwrap_or(&[])));
    let digest = Zeroing(message_digest(&key_hash, prefix, message));
    let mut private_input = Zeroing([0_u8; 128]);
    private_input[..32].copy_from_slice(&private_seed[..]);
    private_input[32..64].copy_from_slice(randomness);
    private_input[64..128].copy_from_slice(&digest[..]);
    let mut private_seed_out = Zeroing([0_u8; 64]);
    hash(&private_input[..], &mut private_seed_out[..]);

    let mut counter = 0_u32;
    while counter < (1 << 16) {
        let masks = Zeroing(expand_mask(
            &private_seed_out,
            u16::try_from(counter).unwrap_or(0),
            params.l,
            params.response_bits(),
            params.gamma1(),
        ));
        let commitment = Zeroing(from_ntt(
            &matrix_vector(&matrix, &to_ntt(&masks, params.l), params),
            params.k,
        ));
        let high = high_vector(&commitment, params);
        let mut w1_bytes = [0_u8; 8 * 128];
        w1_encode(params, &high, &mut w1_bytes);
        let mut challenge_input = [0_u8; 64 + 8 * 128];
        challenge_input[..64].copy_from_slice(&digest[..]);
        let w1_len = usize::try_from(bitlen(params.gamma2_div / 2 - 1)).unwrap_or(0);
        challenge_input[64..64 + params.k * 32 * w1_len].copy_from_slice(&w1_bytes[..params.k * 32 * w1_len]);
        let mut challenge_hash = [0_u8; MAX_CHALLENGE];
        let challenge_len = params.challenge_len();
        hash(&challenge_input[..64 + params.k * 32 * w1_len], &mut challenge_hash[..challenge_len]);
        let challenge = sample_in_ball(&challenge_hash[..challenge_len], params.tau);
        let challenge_hat = challenge.ntt();
        let challenge_first = Zeroing(challenge_product(&challenge_hat, &first_hat, params.l));
        let challenge_second = Zeroing(challenge_product(&challenge_hat, &second_hat, params.k));

        let mut response = Zeroing([DsaPoly::zero(); MAX_L]);
        for index in 0..params.l {
            response[index] = masks[index].add(&challenge_first[index]);
        }
        let mut difference = Zeroing([DsaPoly::zero(); MAX_K]);
        for index in 0..params.k {
            difference[index] = commitment[index].sub(&challenge_second[index]);
        }
        let residue = Zeroing(low_vector(&difference, params));
        let response_ok = all_within(&response[..params.l], params.gamma1() - params.beta());
        let residue_ok = all_within(&residue[..params.k], params.gamma2() - params.beta());
        if !response_ok || !residue_ok {
            counter = counter.wrapping_add(u32::from(u16::try_from(params.l).unwrap_or(0)));
            continue;
        }

        let challenge_low = Zeroing(challenge_product(&challenge_hat, &low_hat, params.k));
        let mut hint = [[0_u8; 256]; MAX_K];
        let mut ones = 0_usize;
        let mut low_ok = true;
        for (index, flags) in hint.iter_mut().enumerate().take(params.k) {
            let shifted = difference[index].add(&challenge_low[index]);
            let low = challenge_low[index].as_array();
            let high = shifted.as_array();
            for (position, flag) in flags.iter_mut().enumerate() {
                let chosen = make_hint(-low[position], high[position], params.alpha(), params.classes());
                *flag = u8::from(chosen);
                ones += usize::from(chosen);
            }
            low_ok &= all_within(core::slice::from_ref(&challenge_low[index]), params.gamma2());
        }
        if low_ok && ones <= params.omega {
            let mut signature = [0_u8; MAX_SIG];
            sig_encode(params, &challenge_hash[..challenge_len], &response, &hint, &mut signature);
            return Some(signature);
        }
        counter = counter.wrapping_add(u32::from(u16::try_from(params.l).unwrap_or(0)));
    }
    None
}

/// Verifies a signature, failing closed on malformed input.
pub(crate) fn verify(
    params: DsaParams,
    public: &[u8],
    message: &[u8],
    context: Option<&[u8]>,
    signature: &[u8],
) -> bool {
    let Some((challenge_hash, response, hint)) = sig_decode(params, signature) else {
        return false;
    };
    if !(0..params.l).all(|index| {
        response[index].as_array().iter().all(|v| centered_abs(*v) < params.gamma1() - params.beta())
    }) {
        return false;
    }
    let (rho, high) = pk_decode(params, public);
    let mut key_hash = [0_u8; 64];
    hash(public, &mut key_hash);
    let header = match context {
        Some(ctx) if ctx.len() <= 255 => Some([0_u8, u8::try_from(ctx.len()).unwrap_or(255)]),
        Some(_) => return false,
        None => None,
    };
    let prefix = header.as_ref().map(|head| (head.as_slice(), context.unwrap_or(&[])));
    let digest = message_digest(&key_hash, prefix, message);
    let challenge = sample_in_ball(&challenge_hash[..params.challenge_len()], params.tau);
    let challenge_hat = challenge.ntt();

    let mut scaled = [DsaPoly::zero(); MAX_K];
    for index in 0..params.k {
        let mut coefficients = [0_i32; 256];
        for (position, value) in high[index].as_array().iter().enumerate() {
            coefficients[position] = (*value * 8192).rem_euclid(Q);
        }
        scaled[index] = DsaPoly::from_coefficients(coefficients);
    }
    let mut scaled_hat = [NttDsaPoly::zero(); MAX_K];
    for index in 0..params.k {
        scaled_hat[index] = challenge_hat.pointwise(&scaled[index].ntt());
    }
    let response_hat = to_ntt(&response, params.l);
    let matrix = expand_a(&rho, params.k, params.l);
    let product = matrix_vector(&matrix, &response_hat, params);
    let mut difference_hat = [NttDsaPoly::zero(); MAX_K];
    for index in 0..params.k {
        difference_hat[index] = product[index].sub(&scaled_hat[index]);
    }
    let difference = from_ntt(&difference_hat, params.k);

    let mut commitment = [DsaPoly::zero(); MAX_K];
    for index in 0..params.k {
        let mut coefficients = [0_i32; 256];
        for (position, value) in difference[index].as_array().iter().enumerate() {
            coefficients[position] = use_hint(
                hint[index][position],
                *value,
                params.alpha(),
                params.classes(),
            );
        }
        commitment[index] = DsaPoly::from_coefficients(coefficients);
    }
    let mut w1_bytes = [0_u8; 8 * 128];
    w1_encode(params, &commitment, &mut w1_bytes);
    let w1_len = usize::try_from(bitlen(params.gamma2_div / 2 - 1)).unwrap_or(0);
    let w1_total = params.k * 32 * w1_len;
    let mut challenge_input = [0_u8; 64 + 8 * 128];
    challenge_input[..64].copy_from_slice(&digest);
    challenge_input[64..64 + w1_total].copy_from_slice(&w1_bytes[..w1_total]);
    let mut recomputed = [0_u8; MAX_CHALLENGE];
    hash(&challenge_input[..64 + w1_total], &mut recomputed[..params.challenge_len()]);
    recomputed[..params.challenge_len()] == challenge_hash[..params.challenge_len()]
}
