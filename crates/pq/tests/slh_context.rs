//! Context and multipart interfaces for SLH-DSA SHA2-128f.

use orion_pq::fake::CounterEntropy;
use orion_pq::slh_dsa::SlhDsaSha2_128f;
use orion_pq::traits::PqSignature;

fn keypair() -> ([u8; 64], [u8; 32]) {
    let mut entropy = CounterEntropy::new(71);
    let mut secret = [0_u8; SlhDsaSha2_128f::SECRET_KEY_LEN];
    let mut public = [0_u8; SlhDsaSha2_128f::PUBLIC_KEY_LEN];
    SlhDsaSha2_128f::generate(&mut entropy, &mut secret, &mut public).expect("keygen");
    (secret, public)
}

#[test]
#[expect(clippy::large_stack_arrays, reason = "fixed SLH-DSA signature buffers")]
fn context_is_bound() {
    let (secret, public) = keypair();
    let mut signature = [0_u8; SlhDsaSha2_128f::SIGNATURE_LEN];
    SlhDsaSha2_128f::sign_with_context(&secret, b"ctx", b"message", &mut signature).expect("sign");
    SlhDsaSha2_128f::verify_with_context(&public, b"ctx", b"message", &signature).expect("verify");
    assert!(
        SlhDsaSha2_128f::verify_with_context(&public, b"other", b"message", &signature).is_err(),
        "wrong context rejected"
    );
    assert!(
        SlhDsaSha2_128f::sign_with_context(&secret, &[7_u8; 256], b"m", &mut signature).is_err(),
        "overlong context rejected"
    );
}

#[test]
#[expect(clippy::large_stack_arrays, reason = "fixed SLH-DSA signature buffers")]
fn multipart_matches_contiguous() {
    let (secret, public) = keypair();
    let parts: [&[u8]; 3] = [b"hello ", b"world", b"!"];
    let mut multipart = [0_u8; SlhDsaSha2_128f::SIGNATURE_LEN];
    let mut contiguous = [0_u8; SlhDsaSha2_128f::SIGNATURE_LEN];
    SlhDsaSha2_128f::sign_multipart(&secret, &parts, &mut multipart).expect("multipart sign");
    SlhDsaSha2_128f::sign_deterministic(&secret, b"hello world!", &mut contiguous)
        .expect("contiguous sign");
    assert_eq!(multipart, contiguous, "same signature");
    SlhDsaSha2_128f::verify_multipart(&public, &parts, &multipart).expect("multipart verify");
}
