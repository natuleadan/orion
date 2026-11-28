//! Module wiring for `orders`.

/// Module descriptor name for `Orders`.
pub const MODULE_NAME: &str = "orders";

/// Returns `(module_name, route_prefix)` wiring metadata.
#[must_use]
pub const fn module_summary() -> (&'static str, &'static str) {
(MODULE_NAME, super::controller::ROUTE_PREFIX)
}
