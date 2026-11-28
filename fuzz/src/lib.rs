//! Standalone fuzzing harness workspace excluded from the main workspace lockfile.

/// Expected number of fuzz targets across all protocol and parser domains.
pub const EXPECTED_TARGET_COUNT: usize = 14;

/// Returns the expected number of fuzz targets for harness verification.
#[must_use]
pub const fn target_count() -> usize {
    EXPECTED_TARGET_COUNT
}
