//! RFC 8032 §7.1 Ed25519 test vectors, strict SUF-CMA adversarial rejections,
//! and composite `ML-DSA + Ed25519` hybrid signature round-trip/tamper tests.

use orion_pq::ed25519::{
    ED25519_PUBLIC_KEY_LEN, ED25519_SECRET_KEY_LEN, ED25519_SIGNATURE_LEN, Ed25519,
};
use orion_pq::error::PqError;
use orion_pq::fake::CounterEntropy;
use orion_pq::hybrid_sig::{MlDsa44Ed25519, MlDsa65Ed25519};
use orion_pq::traits::PqSignature;

fn hex_decode(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0, "even hex length");
    let mut out = Vec::with_capacity(text.len() / 2);
    for pair in text.as_bytes().as_chunks::<2>().0 {
        let hi = nibble(pair[0]);
        let lo = nibble(pair[1]);
        out.push((hi << 4) | lo);
    }
    out
}

fn nibble(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        _ => panic!("invalid hex digit"),
    }
}

fn decode_32(text: &str) -> [u8; 32] {
    hex_decode(text).try_into().expect("32-byte hex")
}

fn decode_64(text: &str) -> [u8; 64] {
    hex_decode(text).try_into().expect("64-byte hex")
}

#[test]
fn rfc8032_test_vector_1_empty_message() {
    let seed = decode_32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    let expected_pk =
        decode_32("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    let expected_sig = decode_64(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
         5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    );

    assert_eq!(Ed25519::public_key_from_seed(&seed), expected_pk);
    let sig = Ed25519::sign_bytes(&seed, b"");
    assert_eq!(sig, expected_sig);
    assert_eq!(Ed25519::verify_bytes(&expected_pk, b"", &sig), Ok(()));
    assert_eq!(
        Ed25519::verify_bytes(&expected_pk, b"x", &sig),
        Err(PqError::InvalidSignature)
    );
}

#[test]
fn rfc8032_test_vector_2_one_byte_message() {
    let seed = decode_32("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
    let expected_pk =
        decode_32("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
    let expected_sig = decode_64(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
         085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    );

    assert_eq!(Ed25519::public_key_from_seed(&seed), expected_pk);
    let sig = Ed25519::sign_bytes(&seed, &[0x72]);
    assert_eq!(sig, expected_sig);
    assert_eq!(Ed25519::verify_bytes(&expected_pk, &[0x72], &sig), Ok(()));
}

#[test]
fn rfc8032_test_vector_3_two_byte_message() {
    let seed = decode_32("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7");
    let expected_pk =
        decode_32("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025");
    let expected_sig = decode_64(
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
         18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    );

    assert_eq!(Ed25519::public_key_from_seed(&seed), expected_pk);
    let sig = Ed25519::sign_bytes(&seed, &[0xaf, 0x82]);
    assert_eq!(sig, expected_sig);
    assert_eq!(Ed25519::verify_bytes(&expected_pk, &[0xaf, 0x82], &sig), Ok(()));
}

#[test]
fn strict_suf_cma_rejects_malleability_non_canonical_and_small_order() {
    let seed = decode_32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    let pk = Ed25519::public_key_from_seed(&seed);
    let valid_sig = Ed25519::sign_bytes(&seed, b"strict-test");
    assert_eq!(Ed25519::verify_bytes(&pk, b"strict-test", &valid_sig), Ok(()));

    // S = L (non-canonical scalar) must be rejected.
    let mut s_eq_l = valid_sig;
    s_eq_l[32..64].copy_from_slice(&decode_32(
        "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",
    ));
    assert_eq!(
        Ed25519::verify_bytes(&pk, b"strict-test", &s_eq_l),
        Err(PqError::InvalidSignature)
    );

    // Non-canonical y = p (2^255 - 19) in public key and R must be rejected.
    let y_eq_p = decode_32("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
    assert_eq!(
        Ed25519::verify_bytes(&y_eq_p, b"strict-test", &valid_sig),
        Err(PqError::InvalidSignature)
    );
    let mut bad_r = valid_sig;
    bad_r[..32].copy_from_slice(&y_eq_p);
    assert_eq!(
        Ed25519::verify_bytes(&pk, b"strict-test", &bad_r),
        Err(PqError::InvalidSignature)
    );

    // Negative zero (x = 0, sign = 1 -> y = 1 with top bit set) must be rejected.
    let mut neg_zero = [0_u8; 32];
    neg_zero[0] = 1;
    neg_zero[31] = 0x80;
    assert_eq!(
        Ed25519::verify_bytes(&neg_zero, b"strict-test", &valid_sig),
        Err(PqError::InvalidSignature)
    );

    // Small-order points (identity, order-2, order-4, order-8) must be rejected as A or R.
    let small_order_points = [
        decode_32("0100000000000000000000000000000000000000000000000000000000000000"),
        decode_32("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        decode_32("0000000000000000000000000000000000000000000000000000000000000000"),
        decode_32("0000000000000000000000000000000000000000000000000000000000000080"),
        decode_32("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
        decode_32("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"),
        decode_32("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
        decode_32("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"),
    ];
    for point in &small_order_points {
        assert_eq!(
            Ed25519::verify_bytes(point, b"strict-test", &valid_sig),
            Err(PqError::InvalidSignature),
            "small-order public key must fail"
        );
        let mut forged = valid_sig;
        forged[..32].copy_from_slice(point);
        assert_eq!(
            Ed25519::verify_bytes(&pk, b"strict-test", &forged),
            Err(PqError::InvalidSignature),
            "small-order R must fail"
        );
    }

    // Trait length enforcement.
    assert_eq!(
        Ed25519::verify(&pk[..31], b"m", &valid_sig),
        Err(PqError::InvalidLength)
    );
    assert_eq!(
        Ed25519::verify(&pk, b"m", &valid_sig[..63]),
        Err(PqError::InvalidLength)
    );
    assert_eq!(Ed25519::PUBLIC_KEY_LEN, ED25519_PUBLIC_KEY_LEN);
    assert_eq!(Ed25519::SECRET_KEY_LEN, ED25519_SECRET_KEY_LEN);
    assert_eq!(Ed25519::SIGNATURE_LEN, ED25519_SIGNATURE_LEN);
}

#[test]
fn composite_mldsa65_ed25519_roundtrip_and_fail_closed_tamper() {
    let mut entropy = CounterEntropy::new(41);
    let mut sk = vec![0_u8; MlDsa65Ed25519::SECRET_KEY_LEN];
    let mut pk = vec![0_u8; MlDsa65Ed25519::PUBLIC_KEY_LEN];
    MlDsa65Ed25519::generate(&mut entropy, &mut sk, &mut pk).expect("keygen");

    let mut sig = vec![0_u8; MlDsa65Ed25519::SIGNATURE_LEN];
    MlDsa65Ed25519::sign(&sk, b"composite-payload", &mut sig).expect("sign");
    assert_eq!(MlDsa65Ed25519::verify(&pk, b"composite-payload", &sig), Ok(()));

    // Tampering with ML-DSA half fails.
    let mut bad_pq = sig.clone();
    bad_pq[0] ^= 0x01;
    assert_eq!(
        MlDsa65Ed25519::verify(&pk, b"composite-payload", &bad_pq),
        Err(PqError::InvalidSignature)
    );

    // Tampering with Ed25519 half fails.
    let mut bad_ed = sig.clone();
    let last = bad_ed.len() - 1;
    bad_ed[last] ^= 0x01;
    assert_eq!(
        MlDsa65Ed25519::verify(&pk, b"composite-payload", &bad_ed),
        Err(PqError::InvalidSignature)
    );

    // Wrong message fails.
    assert_eq!(
        MlDsa65Ed25519::verify(&pk, b"other-payload", &sig),
        Err(PqError::InvalidSignature)
    );
}

#[test]
fn composite_mldsa44_ed25519_roundtrip_and_tamper() {
    let mut entropy = CounterEntropy::new(53);
    let mut sk = vec![0_u8; MlDsa44Ed25519::SECRET_KEY_LEN];
    let mut pk = vec![0_u8; MlDsa44Ed25519::PUBLIC_KEY_LEN];
    MlDsa44Ed25519::generate(&mut entropy, &mut sk, &mut pk).expect("keygen");

    let mut sig = vec![0_u8; MlDsa44Ed25519::SIGNATURE_LEN];
    MlDsa44Ed25519::sign(&sk, b"level-2-composite", &mut sig).expect("sign");
    assert_eq!(MlDsa44Ed25519::verify(&pk, b"level-2-composite", &sig), Ok(()));

    let mut bad_ed = sig.clone();
    let last = bad_ed.len() - 1;
    bad_ed[last] ^= 0x80;
    assert_eq!(
        MlDsa44Ed25519::verify(&pk, b"level-2-composite", &bad_ed),
        Err(PqError::InvalidSignature)
    );
}
