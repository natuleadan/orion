// @custom by orion-gen - preserved across regenerations; edit freely.

//! Hand-written extension point for `orders`.
//! Regeneration overwrites every `@generated` file but never this one;
//! the defaults embedded below are the starting point for hand edits.

/// Domain identifier (default).
pub const DOMAIN_NAME: &str = "orders";

/// Default route prefix (default).
pub const DEFAULT_ROUTE_PREFIX: &str = "/orders";

/// Returns the embedded defaults for `Orders`.
#[must_use]
pub const fn defaults() -> (&'static str, &'static str) {
(DOMAIN_NAME, DEFAULT_ROUTE_PREFIX)
}
