//! Structural check pairing crypto key rotation and SPKI helpers with tests.

const KEYRING: &str = include_str!("../../crypto/src/keyring.rs");
const SPKI: &str = include_str!("../../crypto/src/spki.rs");
const ERROR: &str = include_str!("../../crypto/src/error.rs");
const LIB: &str = include_str!("../../crypto/src/lib.rs");

#[test]
fn keyring_declares_grace_and_is_alloc_gated() {
    assert!(KEYRING.contains("grace_until_ms"));
    assert!(KEYRING.contains("KeyRingError::Expired"));
    assert!(KEYRING.contains("grace_window_expires_previous_keys_but_not_the_active_one"));
    assert!(LIB.contains("#[cfg(feature = \"alloc\")]\npub mod keyring;"));
}

#[test]
fn spki_uses_constant_time_comparison_and_is_alloc_gated() {
    assert!(SPKI.contains("spki_fingerprint"));
    assert!(SPKI.contains("ct_eq(&expected, &actual)"));
    assert!(SPKI.contains("canonical_pin_matches_hex_and_base64_forms"));
    assert!(LIB.contains("#[cfg(feature = \"alloc\")]\npub mod spki;"));
}

#[test]
fn pin_mismatch_has_a_display_arm() {
    assert!(ERROR.contains("PinMismatch"));
    assert!(ERROR.contains("spki pin does not match certificate fingerprint"));
}
