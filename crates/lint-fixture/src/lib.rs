//! Intentionally non-compliant fixture crate for verifying lint enforcement.

/// Triggers `clippy::disallowed_methods` via `to_ne_bytes` and
/// `clippy::fn_params_excessive_bools` via a boolean parameter.
#[must_use]
pub fn intentional_lint_violations(value: u32, use_native_endian: bool) -> [u8; 4] {
    if use_native_endian {
        value.to_ne_bytes()
    } else {
        value.to_le_bytes()
    }
}
