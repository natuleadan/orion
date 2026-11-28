//! Standalone fuzzing harness workspace excluded from the main workspace lockfile.

/// Expected number of fuzz targets across all protocol and parser domains (13 active + 1 Phase 6).
pub const EXPECTED_TARGET_COUNT: usize = 14;

/// Active fuzz target names across all 14 domains (Phases 1 through 6).
pub const ACTIVE_TARGETS: [&str; 14] = [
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
    "fuzz_mux_preface",
    "fuzz_cron_expr",
    "fuzz_h3_frames",
];

/// Returns the expected number of fuzz targets for harness verification.
#[must_use]
pub const fn target_count() -> usize {
    EXPECTED_TARGET_COUNT
}
