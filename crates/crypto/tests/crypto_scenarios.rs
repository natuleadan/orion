//! Scenario, adversarial, and deterministic property tests for `orion-crypto`.

use orion_contracts::test_util::Xoshiro256StarStar;
use orion_crypto::{
    AadBuilder, AeadCipher, CryptoError, DigestChain, SecretBytes, Sha256Hasher,
    Sha384Hasher, Sha512Hasher, decode_base64, decode_base64url, encode_base64, encode_base64url,
    hkdf_sha256, hmac_sha256, hmac_sha384, hmac_sha512, sha384, sha512, verify_hmac_sha384,
    verify_hmac_sha512,
};

#[test]
fn aead_hkdf_and_aad_injectivity() {
    let key = [0x11_u8; 32];
    let cipher = AeadCipher::new(1, SecretBytes::new(key));
    let mut aad_builder = AadBuilder::new();
    aad_builder
        .push_segment(b"tenant-a")
        .expect("aad")
        .push_segment(b"row-42")
        .expect("aad");
    let aad = aad_builder.as_bytes().to_vec();
    let sealed = cipher
        .seal_v1(&[0x22_u8; 24], &aad, b"clinical-field")
        .expect("seal");
    let opened = cipher.open(&aad, &sealed).expect("open");
    assert_eq!(opened, b"clinical-field");

    let mut collision_builder = AadBuilder::new();
    collision_builder
        .push_segment(b"tenant-arow")
        .expect("aad")
        .push_segment(b"-42")
        .expect("aad");
    let aad_collision = collision_builder.as_bytes().to_vec();
    assert_ne!(aad, aad_collision);
    assert_eq!(cipher.open(&aad_collision, &sealed), Err(CryptoError::InvalidTag));

    let mut blind_key = [0_u8; 32];
    hkdf_sha256(b"salt", &key, b"blind-index", &mut blind_key).expect("hkdf");
    assert_ne!(blind_key, key);
    assert_eq!(
        hmac_sha256(&blind_key, b"user@example.com"),
        hmac_sha256(&blind_key, b"user@example.com")
    );
}

#[test]
fn sha384_sha512_hmac_kats_and_canonical_base64() {
    let d384 = sha384(b"abc");
    assert_eq!(
        &d384[..4],
        &[0xcb, 0x00, 0x75, 0x3f],
        "SHA-384('abc') NIST KAT prefix"
    );
    let mut h384 = Sha384Hasher::new();
    h384.update(b"a");
    h384.update(b"bc");
    assert_eq!(h384.finalize(), d384);

    let d512 = sha512(b"abc");
    assert_eq!(
        &d512[..4],
        &[0xdd, 0xaf, 0x35, 0xa1],
        "SHA-512('abc') NIST KAT prefix"
    );
    let mut h512 = Sha512Hasher::new();
    h512.update(b"a");
    h512.update(b"bc");
    assert_eq!(h512.finalize(), d512);

    let tag384 = hmac_sha384(b"k384", b"msg");
    assert!(verify_hmac_sha384(b"k384", b"msg", &tag384));
    assert!(!verify_hmac_sha384(b"k384", b"tampered", &tag384));

    let tag512 = hmac_sha512(b"k512", b"msg");
    assert!(verify_hmac_sha512(b"k512", b"msg", &tag512));
    assert!(!verify_hmac_sha512(b"k512", b"tampered", &tag512));

    let encoded = encode_base64(b"orion");
    assert_eq!(decode_base64(&encoded).expect("b64"), b"orion");
    assert_eq!(decode_base64("b3Jpb24=="), Err(CryptoError::InvalidBase64));

    let b64u = encode_base64url(b"\xfb\xff");
    assert_eq!(decode_base64url(&b64u).expect("b64u"), b"\xfb\xff");
    // Non-canonical trailing bits in 2-char and 3-char Base64url blocks must fail.
    assert_eq!(decode_base64url("AB"), Err(CryptoError::InvalidBase64));
    assert_eq!(decode_base64url("AAA="), Err(CryptoError::InvalidBase64));
}

#[test]
fn secret_redaction_and_digest_chain() {
    let secret = SecretBytes::new([0xaa_u8; 32]);
    assert_eq!(format!("{secret:?}"), "[REDACTED]");
    drop(secret);

    let mut chain = DigestChain::new();
    let d1 = chain.append(b"audit-1");
    let d2 = chain.append(b"audit-2");
    assert_ne!(d1, d2);
    assert!(DigestChain::verify_all([0_u8; 32], [&b"audit-1"[..], &b"audit-2"[..]], d2).is_ok());
    assert_eq!(
        DigestChain::verify_all([0_u8; 32], [&b"audit-1"[..], &b"tampered"[..]], d2),
        Err(CryptoError::ChainTampered)
    );
}

#[test]
fn crypto_property_1000_cases_aead_base64_and_incremental_sha() {
    let mut rng = Xoshiro256StarStar::from_env_or_default(0xA006_A013_A042);
    let cipher = AeadCipher::new(2, SecretBytes::new([0x42_u8; 32]));
    for idx in 0..1_000_u64 {
        let len = usize::try_from(rng.gen_u64_below(140)).unwrap_or(0);
        let mut pt = vec![0_u8; len];
        for byte in &mut pt {
            *byte = u8::try_from(rng.next_u64() & 0xff).unwrap_or(0);
        }
        let mut nonce = [0_u8; 24];
        nonce[..8].copy_from_slice(&idx.to_le_bytes());
        let sealed = cipher.seal_v1(&nonce, b"aad", &pt).expect("seal");
        let opened = cipher.open(b"aad", &sealed).expect("open");
        assert_eq!(opened, pt);

        let b64 = encode_base64(&pt);
        assert_eq!(decode_base64(&b64).expect("b64"), pt);
        let b64u = encode_base64url(&pt);
        assert_eq!(decode_base64url(&b64u).expect("b64u"), pt);

        let mut inc = Sha256Hasher::new();
        let split = len / 2;
        inc.update(&pt[..split]);
        inc.update(&pt[split..]);
        assert_eq!(inc.finalize(), orion_crypto::sha256(&pt));
    }
}
