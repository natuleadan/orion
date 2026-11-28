//! Engine-agnostic data ports, query contracts, `UnitOfWork`, outbox, and error translation.

pub mod driver;
pub mod outbox;
pub mod query;
pub mod uow;

pub use driver::{DataValue, DriverKind, DriverPort, DriverRow, InMemoryDriver};
pub use outbox::{InMemoryOutbox, OutboxContract, OutboxRecord, OutboxStatus};
pub use query::{
    CrudOperation, CrudPolicy, FilterExpr, FilterOp, Projection, QuerySpec, SortDirection,
    SortSpec, TableContract, camel_to_snake_whitelisted,
};
pub use uow::{InMemoryUnitOfWork, StandardErrorTranslator};
