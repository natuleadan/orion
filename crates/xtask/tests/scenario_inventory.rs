//! Adversarial suite presence checks.

use std::path::Path;

#[test]
fn nine_adversarial_suites() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for suite in [
        "crates/contracts/tests/contracts_properties.rs",
        "crates/crypto/tests/aead_vectors.rs",
        "crates/wire/tests/wire_adversarial.rs",
        "crates/auth/tests/authtest.rs",
        "crates/security/tests/security_policies.rs",
        "crates/resilience/tests/resilience_contract.rs",
        "crates/runtime/tests/runtime_lifecycle.rs",
        "crates/transport-rest/tests/rest_contract.rs",
        "crates/facade/tests/protocol_mux.rs",
    ] {
        assert!(root.join(suite).is_file(), "missing adversarial suite {suite}");
    }
}
