//! Engine-agnostic data ports, query contracts, `UnitOfWork`, outbox, ledger, and error translation.

#[cfg(feature = "crypto")]
pub mod access;
#[cfg(feature = "crypto")]
pub mod cursor;
pub mod driver;
pub mod ledger;
pub mod outbox;
pub mod query;
pub mod uow;

pub use driver::{DataValue, DriverKind, DriverPort, DriverRow, InMemoryDriver};
pub use ledger::InMemoryLedger;
#[cfg(feature = "crypto")]
pub use access::{assert_crud_operations, purge_by_id, resolve_page};
#[cfg(feature = "crypto")]
pub use cursor::{CursorRequest, sign_cursor, verify_cursor};
pub use outbox::{
    InMemoryOutbox, OutboxContract, OutboxRecord, OutboxStatus, OUTBOX_LEASE_TTL_MS,
};
pub use query::{
    CrudOperation, CrudPolicy, FilterExpr, FilterOp, MAX_QUERY_LIMIT, MAX_QUERY_OFFSET, Projection,
    QuerySpec, SortDirection, SortSpec, TableContract, camel_to_snake_whitelisted,
};
pub use uow::{InMemoryUnitOfWork, StandardErrorTranslator};
