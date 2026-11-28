//! Application service for `orders`.

use super::dto::{CreateOrdersDto, OrdersView};
use super::entity::OrdersEntity;
use super::repository::OrdersRepository;

/// Coordinates `Orders` use cases.
#[derive(Debug)]
pub struct OrdersService<R> {
repo: R,
}

impl<R: OrdersRepository> OrdersService<R> {
/// Creates a new service instance.
pub const fn new(repo: R) -> Self {
Self { repo }
}

/// Creates and stores a new `Orders`.
pub fn create(&self, id: u64, input: CreateOrdersDto) -> OrdersView {
let entity = OrdersEntity { id, label: input.label };
self.repo.save(entity.clone());
OrdersView { id: entity.id, label: entity.label }
}
}
