//! Data transfer objects for `orders`.

/// Input payload to create a `Orders`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateOrdersDto {
/// Human-readable label.
pub label: String,
}

/// Output view for `Orders`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrdersView {
/// Unique entity identifier.
pub id: u64,
/// Human-readable label.
pub label: String,
}
