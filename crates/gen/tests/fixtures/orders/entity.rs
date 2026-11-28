//! Domain entity for `orders`.

/// Core `Orders` entity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrdersEntity {
/// Unique entity identifier.
pub id: u64,
/// Human-readable label.
pub label: String,
}
