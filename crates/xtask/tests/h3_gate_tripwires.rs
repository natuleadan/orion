//! Structural check for the opt-in HTTP/3 feature and its named corpus seeds.

const MANIFEST: &str = include_str!("../../transport-h3/Cargo.toml");
const SEED_GATES: &str = include_str!("../../transport-h3/tests/h3_seed_gates.rs");

#[test]
fn http3_feature_and_named_seeds_are_frozen() {
    assert!(MANIFEST.contains("http3 = ["));
    for seed in [
        "seed_01_goaway.bin",
        "seed_01_valid_frame.bin",
        "seed_02_oversize_qpack.bin",
        "seed_02_qpack_headers.bin",
        "seed_03_truncated_varint.bin",
    ] {
        assert!(SEED_GATES.contains(seed), "{seed} must have a nominal assertion");
    }
}
