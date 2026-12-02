//! Frozen Zero-Trust gates: eight validation steps and adversarial/property evidence.

use std::path::Path;

const MAIN: &str = include_str!("../src/main.rs");
const TEST_UTIL: &str = include_str!("../../contracts/src/test_util.rs");
const CONTRACTS_PROPERTY: &str = include_str!("../../contracts/tests/contracts_properties.rs");
const CRYPTO_PROPERTY: &str = include_str!("../../crypto/tests/crypto_scenarios.rs");

fn checks_block() -> &'static str {
    let start = MAIN
        .find("let checks = [")
        .expect("validation checks array must exist");
    let rest = &MAIN[start..];
    let end = rest.find("    ];").expect("validation checks array must close");
    &rest[..end]
}

#[test]
fn validation_has_exactly_eight_frozen_gates() {
    let mut depth = 0_i32;
    let mut count = 0_usize;
    for character in checks_block().chars() {
        match character {
            '(' => depth += 1,
            ')' => depth -= 1,
            ',' if depth == 0 => count += 1,
            _ => {}
        }
    }
    assert_eq!(count, 8, "validate must freeze exactly eight gates");
}

#[test]
fn adversarial_suites_carry_tests_and_assertions() {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let suites = [
        "crates/contracts/tests/contracts_properties.rs",
        "crates/crypto/tests/aead_vectors.rs",
        "crates/wire/tests/wire_adversarial.rs",
        "crates/auth/tests/authtest.rs",
        "crates/security/tests/security_policies.rs",
        "crates/resilience/tests/resilience_contract.rs",
        "crates/runtime/tests/runtime_lifecycle.rs",
        "crates/transport-rest/tests/rest_contract.rs",
        "crates/facade/tests/protocol_mux.rs",
    ];
    for suite in suites {
        let source = std::fs::read_to_string(workspace.join(suite))
            .unwrap_or_else(|_| panic!("missing adversarial suite {suite}"));
        assert!(source.contains("#[test]"), "{suite} must declare tests");
        assert!(source.contains("assert"), "{suite} must assert its invariants");
    }
}

#[test]
fn deterministic_property_seed_override_is_wired_to_nominal_sites() {
    assert!(TEST_UTIL.contains("ORION_PROP_SEED"));
    assert!(TEST_UTIL.contains("from_env_or_default"));
    assert!(
        CONTRACTS_PROPERTY.contains("from_env_or_default"),
        "contracts property suite must use the seed override"
    );
    assert!(
        CRYPTO_PROPERTY.contains("from_env_or_default"),
        "crypto property suite must use the seed override"
    );
}
