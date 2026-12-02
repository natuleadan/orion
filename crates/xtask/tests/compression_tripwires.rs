//! Structural check pairing bounded compression helpers with behavioral gates.

const CODEC: &str = include_str!("../../codec/src/compression.rs");
const PIPELINE: &str = include_str!("../../transport-rest/src/pipeline.rs");
const PROPERTIES: &str = include_str!("../../codec/tests/compression_properties.rs");
const GATES: &str = include_str!("../../transport-rest/tests/compression_gates.rs");

#[test]
fn codec_helpers_keep_explicit_bomb_and_cap_guards() {
    assert!(CODEC.contains("gzip_decompress_bounded"));
    assert!(CODEC.contains("DecompressionBomb"));
    assert!(PROPERTIES.contains("seed_02_short.bin"));
    assert!(PROPERTIES.contains("usize::MAX") || PROPERTIES.contains("size - 1"));
}

#[test]
fn egress_pipeline_keeps_the_conditional_guard_and_negotiation() {
    assert!(PIPELINE.contains("body_state == ResponseBody::Present"));
    let lowered = GATES.to_ascii_lowercase();
    assert!(lowered.contains("if-none-match"));
    assert!(lowered.contains("vary"));
    assert!(GATES.contains("with_gzip_threshold(8)"));
}
