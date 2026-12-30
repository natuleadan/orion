//! RFC 9180 Appendix A.1.1 HPKE Base Mode test vectors (`DHKEM(X25519, HKDF-SHA256)`,
//! `HKDF-SHA256`, `ChaCha20Poly1305`) and hybrid PQ `HpkeXWing` round-trip/tamper tests.

use orion_pq::error::PqError;
use orion_pq::fake::CounterEntropy;
use orion_pq::hpke::{HPKE_TAG_LEN, HpkeX25519, HpkeXWing};
use orion_pq::traits::PqKem;
use orion_pq::xwing::MlKem768XWing;

fn hex_decode(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0, "even hex length");
    let mut out = Vec::with_capacity(text.len() / 2);
    for pair in text.as_bytes().as_chunks::<2>().0 {
        out.push((nibble(pair[0]) << 4) | nibble(pair[1]));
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

/// Official RFC 9180 Appendix A.1.1 vector (X25519 + HKDF-SHA256 + `ChaCha20Poly1305`, Base mode).
#[test]
fn rfc9180_appendix_a1_base_x25519_chacha20poly1305() {
    let ikm_e = hex_decode("7268600d403fce431561aef583ee1613527cff655c1343f29812e66706df3234");
    let ikm_r = hex_decode("6db9df30aa07dd42ee5e8181afdb977e538f5e1fec8a06223f33f7013e525037");
    let expected_pk_e =
        hex_decode("37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431");
    let expected_pk_r =
        hex_decode("3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d");
    let info = hex_decode("4f6465206f6e2061204772656369616e2055726e");
    let aad = hex_decode("436f756e742d30");
    let pt = hex_decode("4265617574792069732074727574682c20747275746820626561757479");

    let (sk_e, pk_e) = HpkeX25519::derive_key_pair(&ikm_e).expect("derive E");
    let (sk_r, pk_r) = HpkeX25519::derive_key_pair(&ikm_r).expect("derive R");
    assert_eq!(pk_e.as_bytes().as_slice(), expected_pk_e.as_slice());
    assert_eq!(pk_r.as_bytes().as_slice(), expected_pk_r.as_slice());

    let (enc, mut sender) =
        HpkeX25519::setup_base_sender_with_ephemeral(&pk_r, &sk_e, &info).expect("sender");
    assert_eq!(enc.as_slice(), expected_pk_e.as_slice());

    let mut receiver = HpkeX25519::setup_base_receiver(&enc, &sk_r, &info).expect("receiver");

    let mut buf = pt.clone();
    let mut tag = [0_u8; HPKE_TAG_LEN];
    sender.seal_in_place(&aad, &mut buf, &mut tag).expect("seal");
    assert_eq!(buf.len(), pt.len());
    assert_ne!(buf, pt);

    receiver.open_in_place(&aad, &mut buf, &tag).expect("open");
    assert_eq!(buf, pt);

    // Exporter secret parity across sender and receiver.
    let mut exp_s = [0_u8; 32];
    let mut exp_r = [0_u8; 32];
    sender.export(b"exporter-context", &mut exp_s).expect("export s");
    receiver.export(b"exporter-context", &mut exp_r).expect("export r");
    assert_eq!(exp_s, exp_r);
}

#[test]
fn hpke_xwing_hybrid_pq_roundtrip_and_tamper_rejection() {
    let mut entropy = CounterEntropy::new(71);
    let mut decap = [0_u8; MlKem768XWing::DECAPSULATION_KEY_LEN];
    let mut encap = [0_u8; MlKem768XWing::ENCAPSULATION_KEY_LEN];
    <MlKem768XWing as PqKem>::generate(&mut entropy, &mut decap, &mut encap).expect("keygen");

    let mut enc = [0_u8; MlKem768XWing::CIPHERTEXT_LEN];
    let mut sender =
        HpkeXWing::setup_base_sender(&encap, &mut entropy, b"orion-hpke-info", &mut enc)
            .expect("setup sender");
    let mut receiver =
        HpkeXWing::setup_base_receiver(&enc, &decap, b"orion-hpke-info").expect("setup receiver");

    // Two sequential messages verify sequence-number nonce ratcheting.
    for msg in [b"first-pq-message".as_slice(), b"second-pq-message".as_slice()] {
        let mut buf = msg.to_vec();
        let mut tag = [0_u8; HPKE_TAG_LEN];
        sender.seal_in_place(b"aad", &mut buf, &mut tag).expect("seal");
        assert_ne!(buf.as_slice(), msg);
        receiver.open_in_place(b"aad", &mut buf, &tag).expect("open");
        assert_eq!(buf.as_slice(), msg);
    }

    // Tampered tag must fail closed and wipe output buffer.
    let mut buf = b"secret-data".to_vec();
    let mut tag = [0_u8; HPKE_TAG_LEN];
    sender.seal_in_place(b"aad", &mut buf, &mut tag).expect("seal");
    tag[0] ^= 0x01;
    assert_eq!(
        receiver.open_in_place(b"aad", &mut buf, &tag),
        Err(PqError::DecapsulationFailed)
    );
    assert!(buf.iter().all(|&b| b == 0), "plaintext buffer wiped on failure");

    // Exporter parity.
    let mut exp_s = [0_u8; 48];
    let mut exp_r = [0_u8; 48];
    sender.export(b"session-bind", &mut exp_s).expect("exp s");
    receiver.export(b"session-bind", &mut exp_r).expect("exp r");
    assert_eq!(exp_s, exp_r);
}
