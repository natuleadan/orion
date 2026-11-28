//! Cryptographic test vectors, adversarial checks, property tests, and corpus replay.

use std::fs;
use std::path::Path;

use orion_crypto::rfc_compat::sha1;
use orion_crypto::{
    AadBuilder, AeadCipher, DigestChain, SecretBytes, fuzz_parse, hmac_sha256, sha256,
    verify_hmac_sha256,
};

#[test]
fn nist_sha256_hmac_and_rfc3174_sha1_vectors() {
    assert_eq!(
        sha256(b"abc"),
        [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ]
    );

    let key = [0x0b_u8; 20];
    let tag = hmac_sha256(&key, b"Hi There");
    assert!(verify_hmac_sha256(&key, b"Hi There", &tag));
    assert!(!verify_hmac_sha256(&key, b"Hi There!", &tag));

    assert_eq!(
        sha1(b"abc"),
        [
            0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e, 0x25, 0x71, 0x78, 0x50,
            0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d,
        ]
    );
}

#[test]
fn aead_adversarial_bitflip_aad_collision_downgrade_and_debug_redaction() {
    let key1 = SecretBytes::new([0x11_u8; 32]);
    let key2 = SecretBytes::new([0x22_u8; 32]);
    let cipher = AeadCipher::new(2, key2)
        .with_previous_key(1, key1.clone())
        .with_min_accepted_key_id(2);

    let debug_out = format!("{cipher:?}");
    assert!(!debug_out.contains("17") && !debug_out.contains("34"));

    let nonce = [0x05_u8; 24];
    let mut aad_builder = AadBuilder::new();
    aad_builder
        .push_segment(b"session")
        .expect("domain")
        .push_segment(b"tenant-a")
        .expect("tenant");
    let aad = aad_builder.as_bytes().to_vec();

    let mut sealed = cipher.seal_v1(&nonce, &aad, b"secret-payload").expect("seal v1");
    assert_eq!(cipher.open(&aad, &sealed).expect("open v1"), b"secret-payload");

    // Flip 1 bit in ciphertext/tag must fail authentication.
    let last = sealed.len() - 1;
    sealed[last] ^= 0x01;
    assert!(cipher.open(&aad, &sealed).is_err());

    // AAD domain separation prevents ambiguous concatenation collisions.
    let mut aad_a = AadBuilder::new();
    aad_a.push_segment(b"ab").expect("ab").push_segment(b"c").expect("c");
    let mut aad_b = AadBuilder::new();
    aad_b.push_segment(b"a").expect("a").push_segment(b"bc").expect("bc");
    assert_ne!(aad_a.as_bytes(), aad_b.as_bytes());

    // Downgrade key_id < min_accepted_key_id must be rejected.
    let old_cipher = AeadCipher::new(1, key1);
    let old_env = old_cipher.seal_v1(&nonce, &aad, b"old").expect("old seal");
    assert!(cipher.open(&aad, &old_env).is_err());
}

#[test]
fn aead_block_boundary_properties_and_digest_chain_tamper() {
    let cipher = AeadCipher::new(1, SecretBytes::new([0x33_u8; 32]));
    let dek = SecretBytes::new([0x44_u8; 32]);
    for len in [0_usize, 1, 63, 64, 65, 128, 255] {
        let pt = vec![0x5a_u8; len];
        let mut n1 = [0_u8; 24];
        n1[0] = u8::try_from(len).unwrap_or(0);
        let mut n2 = [1_u8; 24];
        n2[0] = u8::try_from(len).unwrap_or(0);

        let v1 = cipher.seal_v1(&n1, b"aad", &pt).expect("v1");
        assert_eq!(cipher.open(b"aad", &v1).expect("open v1"), pt);

        let v2 = cipher.seal_v2(&dek, &n1, &n2, b"aad", &pt).expect("v2");
        assert_eq!(cipher.open(b"aad", &v2).expect("open v2"), pt);
    }

    let mut chain = DigestChain::new();
    chain.append(b"ev1");
    let head = chain.append(b"ev2");
    assert!(DigestChain::verify_all([0_u8; 32], [&b"ev1"[..], &b"ev2"[..]], head).is_ok());
    assert!(DigestChain::verify_all([0_u8; 32], [&b"ev1"[..], &b"tamper"[..]], head).is_err());
}

#[test]
fn replay_frozen_aead_corpus_without_panics() {
    let corpus_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/aead");
    let entries = fs::read_dir(&corpus_dir).expect("read corpus/aead");
    let mut count = 0_usize;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file() {
            let bytes = fs::read(&path).expect("read seed");
            fuzz_parse(&bytes);
            count += 1;
        }
    }
    assert!(count >= 4, "corpus/aead must contain at least 4 seeds");
}
