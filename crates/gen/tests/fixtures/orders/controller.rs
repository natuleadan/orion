//! Transport controller adapter for `orders`.

/// Canonical base route for `Orders`.
pub const ROUTE_PREFIX: &str = "/orders";

/// Returns the registered route prefix.
#[must_use]
pub const fn route_prefix() -> &'static str {
ROUTE_PREFIX
}
