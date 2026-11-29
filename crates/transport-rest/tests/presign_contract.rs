//! Presigned asset URL scenarios with expiry and tamper detection.

use orion_transport_rest::error::RestError;
use orion_transport_rest::{presign_asset_url, verify_asset_signature};

fn parse_sig(url: &str) -> (u64, String) {
    let query = url.split('?').nth(1).expect("query");
    let mut expires = 0;
    let mut sig = String::new();
    for part in query.split('&') {
        let mut kv = part.split('=');
        match kv.next().unwrap_or("") {
            "expires" => expires = kv.next().unwrap_or("0").parse().expect("expires"),
            "sig" => {
                sig.clear();
                sig.push_str(kv.next().unwrap_or(""));
            }
            _ => {}
        }
    }
    (expires, sig)
}

#[test]
fn signed_url_verifies_with_matching_material() {
    let signed = presign_asset_url("docs/report.pdf", "https://cdn.example.com/assets", b"secret", 60_000, 1_000)
        .expect("signed");
    let (expires, sig) = parse_sig(&signed.url);
    assert_eq!(expires, signed.expires_at_ms);
    verify_asset_signature("docs/report.pdf", expires, &sig, b"secret", 2_000).expect("valid");
}

#[test]
fn tampered_key_is_rejected() {
    let signed = presign_asset_url("a/file.txt", "https://cdn", b"k", 60_000, 0).expect("signed");
    let (expires, sig) = parse_sig(&signed.url);
    let err = verify_asset_signature("a/other.txt", expires, &sig, b"k", 1).expect_err("tampered");
    assert_eq!(err, RestError::NotFound);
}

#[test]
fn expired_url_is_rejected() {
    let signed = presign_asset_url("a/file.txt", "https://cdn", b"k", 1_000, 0).expect("signed");
    let (expires, sig) = parse_sig(&signed.url);
    let err = verify_asset_signature("a/file.txt", expires, &sig, b"k", 1_000).expect_err("expired");
    assert_eq!(err, RestError::NotFound);
}

#[test]
fn wrong_secret_is_rejected() {
    let signed = presign_asset_url("a/file.txt", "https://cdn", b"left", 60_000, 0).expect("signed");
    let (expires, sig) = parse_sig(&signed.url);
    let err = verify_asset_signature("a/file.txt", expires, &sig, b"right", 1).expect_err("wrong key");
    assert_eq!(err, RestError::NotFound);
}

#[test]
fn malformed_signature_is_bad_request() {
    let err = verify_asset_signature("a/file.txt", 1_000, "short", b"k", 0).expect_err("malformed");
    assert!(matches!(err, RestError::BadRequest(_)));
}

#[test]
fn non_hex_signature_is_bad_request() {
    let sig = "z".repeat(64);
    let err = verify_asset_signature("a/file.txt", 1_000, &sig, b"k", 0).expect_err("non hex");
    assert!(matches!(err, RestError::BadRequest(_)));
}

#[test]
fn traversal_key_is_rejected() {
    let err = presign_asset_url("../secret", "https://cdn", b"k", 1_000, 0).expect_err("traversal");
    assert!(matches!(err, RestError::BadRequest(_)));
}
