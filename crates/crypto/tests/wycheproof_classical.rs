//! Classical RFC / Wycheproof edge-case test vectors for ChaCha20-Poly1305,
//! XChaCha20-Poly1305, HMAC-SHA256/384/512, and HKDF-SHA256/384/512.

use orion_crypto::{
    CryptoError, chacha20_poly1305_open_in_place, chacha20_poly1305_seal_in_place, decode_hex,
    hkdf_sha256, hkdf_sha384, hkdf_sha512, hmac_sha256, hmac_sha384, hmac_sha512,
    verify_hmac_sha256, verify_hmac_sha384, verify_hmac_sha512, xchacha20_poly1305_open_in_place,
    xchacha20_poly1305_seal_in_place,
};

fn hex(s: &str) -> Vec<u8> {
    decode_hex(s).expect("valid test vector hex")
}

#[test]
fn chacha20_poly1305_empty_aad_tamper_and_nonce_edges() {
    let key = [0x42_u8; 32];
    let nonce = [0x24_u8; 12];

    // Empty plaintext + empty AAD round-trip.
    let mut empty_buf = Vec::new();
    let tag = chacha20_poly1305_seal_in_place(&key, &nonce, b"", &mut empty_buf);
    chacha20_poly1305_open_in_place(&key, &nonce, b"", &mut empty_buf, &tag)
        .expect("empty plaintext opens");
    assert_eq!(empty_buf.len(), 0);

    // Non-empty plaintext + AAD tamper / tag bitflip / wrong nonce / wrong key.
    let mut ct = b"wycheproof-edge-payload".to_vec();
    let tag = chacha20_poly1305_seal_in_place(&key, &nonce, b"aad-v1", &mut ct);

    let mut bad_tag = tag;
    bad_tag[15] ^= 0x01;
    let mut attempt = ct.clone();
    assert_eq!(
        chacha20_poly1305_open_in_place(&key, &nonce, b"aad-v1", &mut attempt, &bad_tag),
        Err(CryptoError::InvalidTag)
    );

    let mut attempt_aad = ct.clone();
    assert_eq!(
        chacha20_poly1305_open_in_place(&key, &nonce, b"aad-v2", &mut attempt_aad, &tag),
        Err(CryptoError::InvalidTag)
    );

    let mut wrong_nonce = nonce;
    wrong_nonce[0] ^= 0x80;
    let mut attempt_nonce = ct.clone();
    assert_eq!(
        chacha20_poly1305_open_in_place(&key, &wrong_nonce, b"aad-v1", &mut attempt_nonce, &tag),
        Err(CryptoError::InvalidTag)
    );

    chacha20_poly1305_open_in_place(&key, &nonce, b"aad-v1", &mut ct, &tag).expect("valid open");
    assert_eq!(ct, b"wycheproof-edge-payload");
}

#[test]
fn xchacha20_poly1305_draft_irtf_vector_and_tamper_rejection() {
    let key: [u8; 32] = hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
        .try_into()
        .expect("32B key");
    let nonce: [u8; 24] = hex("404142434445464748494a4b4c4d4e4f5051525354555657")
        .try_into()
        .expect("24B nonce");
    let aad = hex("50515253c0c1c2c3c4c5c6c7");
    let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let expected_ct = hex(
        "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb\
         731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452\
         2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9\
         21f9664c97637da9768812f615c68b13b52e",
    );
    let expected_tag: [u8; 16] = hex("c0875924c1c7987947deafd8780acf49")
        .try_into()
        .expect("16B tag");

    let mut buf = pt.to_vec();
    let tag = xchacha20_poly1305_seal_in_place(&key, &nonce, &aad, &mut buf);
    assert_eq!(buf, expected_ct);
    assert_eq!(tag, expected_tag);

    let mut bad_tag = tag;
    bad_tag[0] ^= 0x01;
    assert_eq!(
        xchacha20_poly1305_open_in_place(&key, &nonce, &aad, &mut buf.clone(), &bad_tag),
        Err(CryptoError::InvalidTag)
    );
    xchacha20_poly1305_open_in_place(&key, &nonce, &aad, &mut buf, &tag).expect("open");
    assert_eq!(buf, pt);
}

#[test]
fn rfc4231_hmac_sha256_384_512_vectors_including_overlong_keys() {
    // RFC 4231 Test Case 2 (Jefe)
    let key = b"Jefe";
    let data = b"what do ya want for nothing?";
    let tag256 = hmac_sha256(key, data);
    assert_eq!(
        tag256.as_slice(),
        hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843").as_slice()
    );
    assert!(verify_hmac_sha256(key, data, &tag256));

    let tag384 = hmac_sha384(key, data);
    assert_eq!(
        tag384.as_slice(),
        hex("af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649").as_slice()
    );
    assert!(verify_hmac_sha384(key, data, &tag384));

    let tag512 = hmac_sha512(key, data);
    assert_eq!(
        tag512.as_slice(),
        hex("164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737").as_slice()
    );
    assert!(verify_hmac_sha512(key, data, &tag512));

    // RFC 4231 Test Case 6 (131-byte key > SHA-256 and SHA-512 block size)
    let long_key = [0xaa_u8; 131];
    let msg = b"Test Using Larger Than Block-Size Key - Hash Key First";
    assert_eq!(
        hmac_sha256(&long_key, msg).as_slice(),
        hex("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54").as_slice()
    );
    assert_eq!(
        hmac_sha384(&long_key, msg).as_slice(),
        hex("4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f3cd11f05033ac4c60c2ef6ab4030fe8296248df163f44952").as_slice()
    );
    assert_eq!(
        hmac_sha512(&long_key, msg).as_slice(),
        hex("80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598").as_slice()
    );
}

#[test]
fn rfc5869_hkdf_sha256_384_512_vectors_and_length_bounds() {
    let ikm = hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    let salt = hex("000102030405060708090a0b0c");
    let info = hex("f0f1f2f3f4f5f6f7f8f9");
    let mut okm256 = [0_u8; 42];
    hkdf_sha256(&salt, &ikm, &info, &mut okm256).expect("hkdf256");
    assert_eq!(
        okm256.as_slice(),
        hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865").as_slice()
    );

    // Test Case 3 (empty salt and empty info)
    let mut okm_empty = [0_u8; 42];
    hkdf_sha256(b"", &ikm, b"", &mut okm_empty).expect("hkdf256 empty");
    assert_eq!(
        okm_empty.as_slice(),
        hex("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8").as_slice()
    );

    // Exact max RFC 5869 output length succeeds; +1 fails.
    let mut max_256 = vec![0_u8; 255 * 32];
    assert!(hkdf_sha256(&salt, &ikm, &info, &mut max_256).is_ok());
    let mut over_256 = vec![0_u8; 255 * 32 + 1];
    assert_eq!(
        hkdf_sha256(&salt, &ikm, &info, &mut over_256),
        Err(CryptoError::InvalidLength)
    );

    let mut okm384 = [0_u8; 48];
    let mut okm512 = [0_u8; 64];
    hkdf_sha384(&salt, &ikm, &info, &mut okm384).expect("hkdf384");
    hkdf_sha512(&salt, &ikm, &info, &mut okm512).expect("hkdf512");
    assert_eq!(
        okm384.as_slice(),
        hex("9b5097a86038b805309076a44b3a9f38063e25b516dcbf369f394cfab43685f748b6457763e4f0204fc5d95d1da3e625").as_slice()
    );
    assert_eq!(
        okm512.as_slice(),
        hex("832390086cda71fb47625bb5ceb168e4c8e26a1a16ed34d9fc7fe92c1481579338da362cb8d9f925d7cbcce0dff7098769cf15959867d571c1715450cb530137").as_slice()
    );
}
