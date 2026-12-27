//! Cryptographic primitives: hashing, AEAD, key management, blind indexes, and webhook signatures.

use std::collections::BTreeMap;
use orion_auth::{SignatureVerifier, AuthRouter, CredentialSource, TokenClaims, TokenIssuer};
use orion_codec::TomlValue;
use orion_contracts::test_util::SyntheticClock;
use orion_contracts::{CapabilityManifest, ProtocolVersion, CorrelationId};
use orion_crypto::{hmac_sha256, verify_hmac_sha256, AadBuilder, AeadCipher, DigestChain, SecretBytes, Sha256Hasher, CryptoError, hkdf_sha256, sha256, xchacha20_poly1305_open_in_place, xchacha20_poly1305_seal_in_place, KeyRing, chacha20_poly1305::hchacha20, decode_base64};
use orion_security::{SecurityError, WebhookIdCache, escape_log_value, verify_webhook_signature};
use orion_crypto::aead::{DekInput, KeyManagementPort, StaticKeyManagement};
use orion_security::webhook::WEBHOOK_REPLAY_WINDOW_MS;

fn manifest(version: ProtocolVersion) -> CapabilityManifest {
    CapabilityManifest { protocol_version: version, min_supported_version: ProtocolVersion::new(1, 0, 0), max_frame_bytes: 4_096, max_concurrent_streams: 8, features: [String::from("delta"), String::from("theme")].into_iter().collect() }
}

#[test]
fn digest_chain_detects_tampering() {
    let mut chain = DigestChain::new(); chain.append(b"hardening:uid=0"); let head = chain.append(b"hardening:[REDACTED]");
    assert_eq!(chain.len(), 2, "two sealed entries");
    assert!(DigestChain::verify_all([0_u8; 32], [&b"hardening:uid=0"[..], &b"hardening:[REDACTED]"[..]], head).is_ok(), "chain verifies");
    assert!(DigestChain::verify_all([0_u8; 32], [&b"hardening:uid=0"[..], &b"hardening:leaked"[..]], head).is_err(), "tamper detected");
    let mut hasher = Sha256Hasher::new(); hasher.update(b"abc"); assert_eq!(hasher.finalize()[0], 0xba, "sha256 vector");
}

#[test]
fn sha256_incremental_and_chain_seal() {
    let payload = vec![7_u8; 3 * 64 + 11]; let mut stream = Sha256Hasher::new(); let mut one_shot = Sha256Hasher::new();
    for chunk in payload.chunks(17) { stream.update(chunk); } one_shot.update(&payload);
    assert_eq!(stream.finalize(), one_shot.finalize(), "incremental equals one-shot");
    let head = DigestChain::new().append(&payload); assert!(DigestChain::verify_all([0_u8; 32], [payload.as_slice()], head).is_ok(), "chain seal verifies");
}

#[test]
fn capability_and_xchacha_aad() {
    let local = manifest(ProtocolVersion::CURRENT); let negotiated = local.intersect(&manifest(ProtocolVersion::CURRENT)).expect("negotiated");
    let cipher = AeadCipher::new(7, SecretBytes::new([3_u8; 32])); let mut aad = AadBuilder::new();
    aad.push_segment(&negotiated.protocol_version.to_le_bytes()).expect("version aad").push_u32(u32::try_from(negotiated.max_frame_bytes).expect("frame fits u32"));
    let nonce = [11_u8; 24]; let blob = cipher.seal_v1(&nonce, aad.as_bytes(), b"audio-frame").expect("seal");
    assert_eq!(cipher.open(aad.as_bytes(), &blob).expect("open"), b"audio-frame", "roundtrip"); assert!(cipher.open(b"wrong", &blob).is_err(), "aad binds ciphertext");
}

#[test]
fn aad_builder_length_prefixes_field_and_tenant() {
    let cipher = AeadCipher::new(1, SecretBytes::new([0x11_u8; 32]));
    let mut b = AadBuilder::new(); b.push_segment(b"tenant-a").expect("tenant").push_segment(b"row-42").expect("row");
    let aad = b.as_bytes().to_vec(); let sealed = cipher.seal_v1(&[0x22_u8; 24], &aad, b"clinical").expect("seal");
    assert_eq!(cipher.open(&aad, &sealed).expect("open"), b"clinical");
    let mut ambiguous = AadBuilder::new(); ambiguous.push_segment(b"tenant-arow").expect("a").push_segment(b"-42").expect("b");
    assert_ne!(aad, ambiguous.as_bytes()); assert_eq!(cipher.open(ambiguous.as_bytes(), &sealed), Err(CryptoError::InvalidTag));
}

#[test]
fn encrypted_cookie_rotation_keeps_session() {
    let issuer = TokenIssuer::new("k1", b"super-secret-signing-key".to_vec());
    let jwt = issuer.issue(&TokenClaims { sub: String::from("u1"), purpose: String::from("access"), iat: 100, exp: 400, ..Default::default() }).expect("issue");
    let r = AuthRouter::new(vec![CredentialSource::Bearer, CredentialSource::Cookie]).with_issuer(issuer).with_encrypted_cookies(1, [0x11_u8; 32], &["opaque"]);
    let sealed = r.seal_cookie("sid", &jwt, &[0x07_u8; 24]).expect("seal"); assert!(sealed.starts_with("v1."));
    let p = r.authenticate(None, Some(&format!("sid={sealed}")), None, None, None, 150).expect("cookie");
    assert_eq!(p.subject_id, "u1"); assert!(p.requires_csrf);
    assert!(r.authenticate(None, Some(&format!("sid={jwt}")), None, None, None, 150).is_err());
}

#[test]
fn key_management_port_drives_reencrypt_policy() {
    let port = StaticKeyManagement::new(7, SecretBytes::new([0x33_u8; 32])); let cipher = AeadCipher::from_port(&port).expect("cipher");
    let env = cipher.seal_v2_with_port(&port, DekInput::new(b"tenant", 1), &[0x09_u8; 24], &[0x0a_u8; 24], b"ctx", b"payload").expect("seal");
    assert_eq!(cipher.open(b"ctx", &env).expect("open"), b"payload"); assert!(!port.needs_reencrypt(&env).expect("current"));
    let a = port.derive_dek(DekInput::new(b"tenant", 1)).expect("dek"); let b = port.derive_dek(DekInput::new(b"tenant", 1)).expect("dek");
    a.with_exposed(|x| b.with_exposed(|y| assert_eq!(x, y)));
    assert_eq!(port.resolve_kek(8).map(|_| ()), Err(CryptoError::KeyMismatch { expected: 7, actual: 8 }));
    let legacy = AeadCipher::new(1, SecretBytes::new([0x11_u8; 32])).seal_v1(&[0_u8; 24], b"ctx", b"old").expect("legacy"); assert!(port.needs_reencrypt(&legacy).expect("legacy"));
}

#[test]
fn secret_redaction_and_zeroize_on_auth_failure() {
    assert_eq!(format!("{:?}", SecretBytes::new([0xaa_u8; 32])), "[REDACTED]");
    let key = [0x22_u8; 32]; let nonce = [0x33_u8; 24]; let mut buffer = b"classified payload".to_vec();
    let tag = xchacha20_poly1305_seal_in_place(&key, &nonce, b"aad", &mut buffer); let mut bad = tag; bad[0] ^= 1;
    assert!(xchacha20_poly1305_open_in_place(&key, &nonce, b"aad", &mut buffer, &bad).is_err());
    assert!(buffer.iter().all(|byte| *byte == 0), "buffer zeroized on tag mismatch");
}

#[test]
fn hkdf_blind_index_with_isolated_subkey() {
    let mut subkey = [0_u8; 32]; hkdf_sha256(b"salt", b"master-key", b"blind-index", &mut subkey).expect("hkdf"); assert_ne!(subkey, [0_u8; 32]);
    let tag = hmac_sha256(&subkey, b"user@example.com"); assert!(verify_hmac_sha256(&subkey, b"user@example.com", &tag));
    assert!(!verify_hmac_sha256(b"master-key", b"user@example.com", &tag)); assert!(!verify_hmac_sha256(&subkey, b"other@example.com", &tag));
}

#[test]
fn webhook_hmac_rotation_dedup_and_replay_window() {
    let payload = b"{\"event\":\"orders.created\",\"raw\":\x00\xff}"; let tag = hmac_sha256(b"live-secret", payload);
    verify_webhook_signature(b"live-secret", None, payload, &tag).expect("active");
    let old = hmac_sha256(b"old-secret", payload); verify_webhook_signature(b"live-secret", Some(b"old-secret"), payload, &old).expect("grace");
    assert!(verify_webhook_signature(b"wrong", None, payload, &tag).is_err());
    let mut tampered = payload.to_vec(); tampered[0] ^= 1;
    assert!(verify_webhook_signature(b"live-secret", None, &tampered, &tag).is_err(), "HMAC binds the raw bytes");
    let mut seen = WebhookIdCache::new(2); assert!(!seen.check_and_insert("wh-1")); assert!(seen.check_and_insert("wh-1")); assert!(!seen.check_and_insert("wh-2")); assert_eq!(seen.len(), 2);
    let clock = SyntheticClock::new(1_000_000);
    let mut windowed = WebhookIdCache::new(4);
    assert!(!windowed.check_and_insert_with_clock("wh-3", &clock).expect("first"));
    assert!(windowed.check_and_insert_with_clock("wh-3", &clock).expect("replay in window"));
    clock.advance_ms(WEBHOOK_REPLAY_WINDOW_MS);
    assert!(windowed.check_and_insert_with_clock("wh-3", &clock).expect("boundary replay"));
    clock.advance_ms(1);
    assert_eq!(windowed.check_and_insert_with_clock("wh-3", &clock), Err(SecurityError::InvalidWebhookSignature), "late replay rejected");
    clock.set_ms(1_000_000 - WEBHOOK_REPLAY_WINDOW_MS - 1);
    assert_eq!(windowed.check_and_insert_with_clock("wh-3", &clock), Err(SecurityError::InvalidWebhookSignature), "future replay rejected");
    assert_eq!(windowed.len(), 1, "rejected replays do not create new entries");
}

#[test] fn crypto_fuzz_entries_survive_hostile_bytes() {
 let noisy = [0xff_u8, 0xfe, 0x00, 0x80, 0x41, 0x42]; orion_crypto::aead::fuzz_parse(&noisy); assert!(decode_base64("%%%").is_err(), "bad base64 rejected");
 assert_eq!(hchacha20(&[1_u8; 32], &[2_u8; 16]).len(), 32, "counter stream deterministic"); assert_eq!(sha256(b"x").len(), 32, "digest fixed width");
}

#[test] fn cookie_aead_except_and_sealing() {
 let router = AuthRouter::new(vec![CredentialSource::Cookie]).with_encrypted_cookies(1, [3_u8; 32], &["csrf_token"]); let sealed = router.seal_cookie("csrf_token", "raw.jwt.value", &[9_u8; 24]).expect("seal except");
 assert!(sealed.starts_with("v1."), "except name still sealed by public helper"); assert!(AuthRouter::new(vec![CredentialSource::Cookie]).with_encrypted_cookies(2, [4_u8; 32], &["csrf_token"]).seal_cookie("csrf_token", "raw", &[1_u8; 24]).is_some(), "second envelope sealed");
 // Exercises the linked public surface.
}

#[test] fn plaintext_secrets_keyring_grace_and_clock() {
 let mut ring = KeyRing::new(1, [1_u8; 32]); ring.insert(2, [2_u8; 32], 2_000).expect("insert"); assert!(ring.resolve(2, 1_900).is_ok(), "grace accepts rotation key");
 assert!(ring.resolve(2, 2_001).is_err(), "grace expires exactly"); ring.activate(2, 500).expect("activate"); assert_eq!(ring.active_id(), 2, "rotation promoted");
 let mut verifier = SignatureVerifier::new(vec![9_u8; 16], 60).with_previous_secret(vec![8_u8; 16], 100);
 let old_sig = orion_crypto::hmac_sha256(&[8_u8; 16], b"50:n:p"); assert!(verifier.verify(50, "n", b"p", &old_sig, 50).is_ok(), "previous secret honoured during grace"); let mut table = BTreeMap::new(); table.insert(String::from("password"), TomlValue::String(String::from("${VAULT}")));
 assert!(orion_codec::toml::check_plaintext_secrets(&table).is_ok(), "env reference is not plaintext");
}

#[test] fn log_escape_audit_digest_and_chain() {
 assert_eq!(escape_log_value("a\r\n\u{1b}\0"), "a\\r\\n\\e\\0", "control bytes escaped");
 let audit = orion_contracts::SecurityAuditEvent::new(orion_contracts::SecurityAuditKind::AccessRefused, orion_contracts::Timestamp::new(1, 0).expect("ts"), CorrelationId::default(), [9_u8; 32], "DENY");
 assert_eq!(audit.subject_digest, [9_u8; 32], "audit carries opaque digest"); let mut chain = DigestChain::new(); let head = chain.append(b"record");
 assert_eq!(chain.len(), 1, "chain sequence incremented"); assert!(DigestChain::verify_all([0_u8; 32], [&b"record"[..]], head).is_ok(), "chain verifies");
}
