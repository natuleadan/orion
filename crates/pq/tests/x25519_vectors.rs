//! RFC 7748 test vectors plus deterministic Diffie-Hellman properties.

use orion_pq::{PqError, X25519PublicKey, X25519SecretKey, x25519};

fn decode<const N: usize>(hex: &str) -> [u8; N] {
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex pair"))
        .collect();
    bytes.try_into().expect("expected length")
}

#[test]
fn rfc_section_5_2_first_vector() {
    let scalar = decode("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
    let point = decode("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
    let expected = decode("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
    assert_eq!(x25519(scalar, point), expected, "RFC 7748 5.2 vector one");
}

#[test]
fn rfc_section_5_2_second_vector() {
    let scalar = decode("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d");
    let point = decode("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493");
    let expected = decode("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957");
    assert_eq!(x25519(scalar, point), expected, "RFC 7748 5.2 vector two");
}

#[test]
fn rfc_section_5_2_iterated_vectors() {
    let start = decode("0900000000000000000000000000000000000000000000000000000000000000");
    let once = x25519(start, start);
    assert_eq!(x25519(start, start), once, "ladder is deterministic");
    let mut key = start;
    let mut point = start;
    for _ in 0..1_000 {
        let next = x25519(key, point);
        point = key;
        key = next;
    }
    let after_thousand =
        decode("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51");
    assert_eq!(key, after_thousand, "one thousand iterations");
}

#[test]
fn rfc_section_6_1_diffie_hellman() {
    let alice = X25519SecretKey::from_bytes(decode(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    ));
    let bob = X25519SecretKey::from_bytes(decode(
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
    ));
    let alice_public = alice.public_key();
    let bob_public = bob.public_key();
    assert_eq!(
        alice_public.as_bytes(),
        &decode::<32>("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"),
        "alice public"
    );
    assert_eq!(
        bob_public.as_bytes(),
        &decode::<32>("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"),
        "bob public"
    );
    let expected = decode("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    assert_eq!(
        alice.agree(&bob_public).expect("alice agrees"),
        expected,
        "alice shared"
    );
    assert_eq!(
        bob.agree(&alice_public).expect("bob agrees"),
        expected,
        "bob shared"
    );
}

#[test]
fn all_zero_peer_is_rejected_fail_closed() {
    let secret = X25519SecretKey::from_bytes([0x42; 32]);
    let low_order_points = [
        // 0
        "0000000000000000000000000000000000000000000000000000000000000000",
        // 1
        "0100000000000000000000000000000000000000000000000000000000000000",
        // Order-8 point (u = 325606250916557431795983626356110631294008115727848805560023387167927233504)
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        // Order-8 point (u = 39382357235489614581723060781553021112529911719440698176882885853963445705823)
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        // p - 1
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        // p (non-canonical 0)
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        // p + 1 (non-canonical 1)
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ];
    for hex_pt in low_order_points {
        let peer = X25519PublicKey::from_bytes(decode::<32>(hex_pt));
        assert_eq!(
            secret.agree(&peer),
            Err(PqError::AllZeroSharedSecret),
            "low-order X25519 point {hex_pt} must fail closed"
        );
    }
}

#[test]
fn secret_rejects_wrong_length() {
    assert!(matches!(
        X25519SecretKey::from_slice(&[0x01; 31]),
        Err(PqError::InvalidLength)
    ));
    assert!(matches!(
        X25519SecretKey::from_slice(&[0x01; 33]),
        Err(PqError::InvalidLength)
    ));
}

#[test]
fn agreement_commutes_on_deterministic_seeds() {
    use orion_contracts::test_util::Xoshiro256StarStar;
    use orion_contracts::EntropySource;

    let mut rng = Xoshiro256StarStar::from_seed(0x5eed_1234);
    for _ in 0..8 {
        let mut a = [0_u8; 32];
        let mut b = [0_u8; 32];
        rng.fill_bytes(&mut a);
        rng.fill_bytes(&mut b);
        let alice = X25519SecretKey::from_bytes(a);
        let bob = X25519SecretKey::from_bytes(b);
        let shared_a = alice.agree(&bob.public_key()).expect("alice agrees");
        let shared_b = bob.agree(&alice.public_key()).expect("bob agrees");
        assert_eq!(shared_a, shared_b, "commutativity");
        assert_ne!(shared_a, [0_u8; 32], "non-degenerate");
    }
}
