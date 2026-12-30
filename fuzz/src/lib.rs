//! Standalone fuzzing harness workspace excluded from the main workspace lockfile.

/// Expected number of fuzz targets across all protocol and parser domains (26 active targets).
pub const EXPECTED_TARGET_COUNT: usize = 26;

/// Active fuzz target names across all protocol and parser domains.
pub const ACTIVE_TARGETS: [&str; 26] = [
    "fuzz_json_parser",
    "fuzz_toml_parser",
    "fuzz_gzip_inflate",
    "fuzz_sse_decoder",
    "fuzz_wire_reassembler",
    "fuzz_aead_blob",
    "fuzz_jwt_verify",
    "fuzz_ssrf_url",
    "fuzz_rest_extractors",
    "fuzz_wss_frames",
    "fuzz_grpc_frames",
    "fuzz_grpc_gateway",
    "fuzz_mux_preface",
    "fuzz_cron_expr",
    "fuzz_h3_frames",
    "fuzz_mcp_jsonrpc",
    "fuzz_multipart",
    "fuzz_post_sse",
    "fuzz_presign_url",
    "fuzz_webhook_verify",
    "fuzz_dsa_decode",
    "fuzz_mlkem_decap",
    "fuzz_xwing_decap",
    "fuzz_slh_verify",
    "fuzz_hybrid_hello",
    "fuzz_x25519_exchange",
];

/// Returns the expected number of fuzz targets for harness verification.
#[must_use]
pub const fn target_count() -> usize {
    EXPECTED_TARGET_COUNT
}
