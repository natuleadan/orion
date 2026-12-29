#![doc = include_str!("../README.md")]

#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(feature = "alloc")]
extern crate alloc;

// Shared stores need atomics when `std` is off: `std` provides
// `std::sync::Mutex`, otherwise the consumer-provided [`Lock`] implementation
// behind shared `Arc` handles requires atomic compare-and-swap, which targets
// like `riscv32imc` lack. There the store modules stay compiled out, mirroring
// the `natuleadan-orion-contracts` policy for atomics-gated items.
#[cfg(any(feature = "std", all(feature = "alloc", target_has_atomic = "ptr")))]
pub mod driver;
#[cfg(all(feature = "crypto", any(feature = "std", all(feature = "alloc", target_has_atomic = "ptr"))))]
pub mod access;
#[cfg(all(feature = "crypto", any(feature = "std", all(feature = "alloc", target_has_atomic = "ptr"))))]
pub mod cursor;
#[cfg(any(feature = "std", all(feature = "alloc", target_has_atomic = "ptr")))]
pub mod guards;
#[cfg(all(feature = "crypto", any(feature = "std", all(feature = "alloc", target_has_atomic = "ptr"))))]
pub mod migration;
#[cfg(any(feature = "std", all(feature = "alloc", target_has_atomic = "ptr")))]
pub mod ledger;
#[cfg(any(feature = "std", all(feature = "alloc", target_has_atomic = "ptr")))]
pub mod lock;
#[cfg(any(feature = "std", all(feature = "alloc", target_has_atomic = "ptr")))]
pub mod outbox;
#[cfg(any(feature = "std", all(feature = "alloc", target_has_atomic = "ptr")))]
pub mod pool;
#[cfg(any(feature = "std", all(feature = "alloc", target_has_atomic = "ptr")))]
pub mod pool_keyed;
pub mod pool_stats;
#[cfg(any(feature = "std", all(feature = "alloc", target_has_atomic = "ptr")))]
pub mod query;
#[cfg(any(feature = "std", all(feature = "alloc", target_has_atomic = "ptr")))]
pub mod table;
#[cfg(any(feature = "std", all(feature = "alloc", target_has_atomic = "ptr")))]
pub(crate) mod timeout;
#[cfg(any(feature = "std", all(feature = "alloc", target_has_atomic = "ptr")))]
pub mod uow;
#[cfg(any(feature = "std", all(feature = "alloc", target_has_atomic = "ptr")))]
pub mod rw_router;
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
pub mod cached_driver;

#[cfg(any(feature = "std", all(feature = "alloc", target_has_atomic = "ptr")))]
pub use rw_router::ReadWriteRouter;
#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
pub use cached_driver::CachedDriver;
#[cfg(any(feature = "std", all(feature = "alloc", target_has_atomic = "ptr")))]
pub use driver::{
    DataValue, DialectMarker, DriverKind, DriverPort, DriverRow, GenericInMemoryDriver,
    project_row,
};
#[cfg(feature = "std")]
pub use driver::InMemoryDriver;
#[cfg(any(feature = "std", all(feature = "alloc", target_has_atomic = "ptr")))]
pub use guards::{QueryBudgetDriver, ReadOnlyDriver};
#[cfg(all(feature = "crypto", any(feature = "std", all(feature = "alloc", target_has_atomic = "ptr"))))]
pub use migration::{
    AppliedMigration, MigrationScript, migration_checksum_hex, plan_pending_migrations,
};
#[cfg(any(feature = "std", all(feature = "alloc", target_has_atomic = "ptr")))]
pub use ledger::GenericInMemoryLedger;
#[cfg(feature = "std")]
pub use ledger::InMemoryLedger;
#[cfg(all(feature = "crypto", any(feature = "std", all(feature = "alloc", target_has_atomic = "ptr"))))]
pub use access::{assert_crud_operations, purge_by_id, resolve_page};
#[cfg(all(feature = "crypto", any(feature = "std", all(feature = "alloc", target_has_atomic = "ptr"))))]
pub use cursor::{CursorRequest, sign_cursor, verify_cursor};
#[cfg(any(feature = "std", all(feature = "alloc", target_has_atomic = "ptr")))]
pub use lock::{Lock, LockFactory, PoisonError};
#[cfg(feature = "std")]
pub use lock::StdFactory;
#[cfg(any(feature = "std", all(feature = "alloc", target_has_atomic = "ptr")))]
pub use outbox::{
    GenericInMemoryOutbox, OutboxContract, OutboxRecord, OutboxRecovery, OutboxStatus, OUTBOX_LEASE_TTL_MS,
};
#[cfg(feature = "std")]
pub use outbox::InMemoryOutbox;
#[cfg(any(feature = "std", all(feature = "alloc", target_has_atomic = "ptr")))]
pub use pool::{DEGRADED_UTILIZATION_PCT, PoolPermit, PoolRegistry, SessionFactory, SessionPool};
#[cfg(any(feature = "std", all(feature = "alloc", target_has_atomic = "ptr")))]
pub use pool_keyed::{KeyedPoolPermit, KeyedResourcePool};
pub use pool_stats::{PoolLifecycleConfig, PoolStats};
#[cfg(feature = "std")]
pub use pool::{StdPoolPermit, StdPoolRegistry, StdSessionPool};
#[cfg(any(feature = "std", all(feature = "alloc", target_has_atomic = "ptr")))]
pub use query::{
    CrudOperation, CrudPolicy, FilterExpr, FilterOp, MAX_QUERY_LIMIT, MAX_QUERY_OFFSET, Projection,
    QuerySpec, SortDirection, SortSpec, TableContract, camel_to_snake_whitelisted,
};
#[cfg(any(feature = "std", all(feature = "alloc", target_has_atomic = "ptr")))]
pub use table::{MutationPort, TableRow, TypedTable};
#[cfg(any(feature = "std", all(feature = "alloc", target_has_atomic = "ptr")))]
pub use uow::{GenericInMemoryUnitOfWork, StandardErrorTranslator, TxScope};
#[cfg(feature = "std")]
pub use uow::InMemoryUnitOfWork;
