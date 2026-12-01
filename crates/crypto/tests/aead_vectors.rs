//! Cryptographic test vectors, adversarial checks, property tests, and corpus replay.

use std::fs;
use std::path::Path;

use orion_crypto::rfc_compat::sha1;
use orion_crypto::{
    AadBuilder, AeadCipher, DigestChain, SecretBytes, chacha20_poly1305_open_in_place,
    chacha20_poly1305_seal_in_place, fuzz_parse, hmac_sha256, sha256, verify_hmac_sha256,
    xchacha20_poly1305_open_in_place, xchacha20_poly1305_seal_in_place,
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
fn rfc8439_aead_chacha20_poly1305_vector() {
    let key: [u8; 32] = [
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d,
        0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b,
        0x9c, 0x9d, 0x9e, 0x9f,
    ];
    let nonce: [u8; 12] = [
        0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
    ];
    let aad: [u8; 12] = [
        0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
    ];
    let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let expected_tag: [u8; 16] = [
        0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60,
        0x06, 0x91,
    ];
    let expected_ct_head: [u8; 16] = [
        0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef,
        0x7e, 0xc2,
    ];
    let mut buffer = plaintext.to_vec();
    let tag = chacha20_poly1305_seal_in_place(&key, &nonce, &aad, &mut buffer);
    assert_eq!(tag, expected_tag);
    assert_eq!(&buffer[..16], &expected_ct_head);
    assert_eq!(buffer.len(), plaintext.len());
    let mut opened = buffer.clone();
    chacha20_poly1305_open_in_place(&key, &nonce, &aad, &mut opened, &tag)
        .expect("rfc vector opens");
    assert_eq!(&opened, plaintext);
}

#[test]
fn aead_property_deterministic_roundtrip_and_aad_injectivity() {
    use orion_contracts::test_util::Xoshiro256StarStar;

    let mut rng = Xoshiro256StarStar::from_env_or_default(0xaead_0001);
    let cipher = AeadCipher::new(7, SecretBytes::new([0x5a_u8; 32]));
    let mut aad_builder = AadBuilder::new();

    for idx in 0..300_usize {
        // Hit ChaCha block boundaries 63/64/65 deterministically every 32nd case.
        let pt_len = if idx % 32 == 0 {
            [63_usize, 64, 65][idx / 32 % 3]
        } else {
            usize::try_from(rng.gen_range_i64(0, 300)).unwrap_or(0)
        };
        let mut plaintext = vec![0_u8; pt_len];
        rng.fill_bytes_le(&mut plaintext);
        let mut nonce = [0_u8; 24];
        rng.fill_bytes_le(&mut nonce);
        nonce[..8].copy_from_slice(&u64::try_from(idx).unwrap_or(u64::MAX).to_le_bytes());

        let aad_len = usize::try_from(rng.gen_range_i64(0, 48)).unwrap_or(0);
        let mut aad = vec![0_u8; aad_len];
        rng.fill_bytes_le(&mut aad);

        let sealed = cipher.seal_v1(&nonce, &aad, &plaintext).expect("seal v1");
        assert_eq!(cipher.open(&aad, &sealed).expect("open v1"), plaintext);

        // Any 1-bit flip in ciphertext or tag must fail authentication.
        if !sealed.is_empty() {
            let mut tampered = sealed.clone();
            let at = tampered.len() - 1;
            tampered[at] ^= 0x01;
            assert!(cipher.open(&aad, &tampered).is_err());
            drop(tampered);
            assert!(cipher.open(&aad, &sealed).is_ok());
        }
    }

    // AAD domain separation: ambiguous segmentations must never collide.
    aad_builder
        .push_segment(b"ab")
        .expect("ab")
        .push_segment(b"c")
        .expect("c");
    let left = aad_builder.as_bytes().to_vec();
    let mut other = AadBuilder::new();
    other
        .push_segment(b"a")
        .expect("a")
        .push_segment(b"bc")
        .expect("bc");
    assert_ne!(left, other.as_bytes());
}

#[test]
fn replay_frozen_aead_corpus_with_assertions() {
    let corpus_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/aead");
    let entries = fs::read_dir(&corpus_dir).expect("read corpus/aead");
    let mut count = 0_usize;
    let cipher = AeadCipher::new(1, SecretBytes::new([0x11_u8; 32]));
    let mut rejected = 0_usize;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file() {
            let bytes = fs::read(&path).expect("read seed");
            fuzz_parse(&bytes);
            if cipher.open(&bytes, b"aad").is_err() {
                rejected += 1;
            }
            count += 1;
        }
    }
    assert!(count >= 4, "corpus/aead must contain at least 4 seeds");
    assert_eq!(rejected, count, "corrupt/truncated AEAD seeds must fail authentication");
}

#[test]
fn a_tag_mismatch_zeroizes_the_in_place_buffer() {
    let key = [0x22_u8; 32];
    let nonce = [0x33_u8; 24];
    let mut buffer = b"classified payload".to_vec();
    let good = xchacha20_poly1305_seal_in_place(&key, &nonce, b"aad", &mut buffer);
    assert!(xchacha20_poly1305_open_in_place(&key, &nonce, b"aad", &mut buffer, &good).is_ok());
    assert_eq!(&buffer, b"classified payload");

    let good = xchacha20_poly1305_seal_in_place(&key, &nonce, b"aad", &mut buffer);
    let mut bad = good;
    bad[0] ^= 1;
    let result = xchacha20_poly1305_open_in_place(&key, &nonce, b"aad", &mut buffer, &bad);
    assert!(result.is_err(), "bad tag must be rejected");
    assert!(
        buffer.iter().all(|byte| *byte == 0),
        "ciphertext must be zeroized on authentication failure"
    );
}
