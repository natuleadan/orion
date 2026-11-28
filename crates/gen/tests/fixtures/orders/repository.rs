//! Repository port for `orders`.

use super::entity::OrdersEntity;

/// Persistence port for `Orders` entities.
pub trait OrdersRepository: Send + Sync {
/// Finds an entity by identifier.
fn find_by_id(&self, id: u64) -> Option<OrdersEntity>;
/// Persists an entity.
fn save(&self, entity: OrdersEntity);
}
