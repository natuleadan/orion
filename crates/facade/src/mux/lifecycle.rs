//! Adapter boot/shutdown ordering and fuzz-target entry helpers.

use orion_contracts::DomainError;

use super::mux_fuzz;

/// Computes unified adapter shutdown (drain) order: strict reverse of boot order.
///
/// # Errors
///
/// Returns [`DomainError`] (`Internal`) when the adapter graph contains a cycle.
pub fn adapter_shutdown_order(
    defs: &[(&'static str, &[&'static str])],
) -> Result<Vec<&'static str>, DomainError> {
    let mut order = super::adapter_boot_order(defs)?;
    order.reverse();
    Ok(order)
}

/// Fuzz-target entry helper for `fuzz_mux_preface`.
pub fn fuzz_parse_mux(data: &[u8]) {
    mux_fuzz::exercise(data);
}
