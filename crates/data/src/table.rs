//! Typed table helper over the driver ports.
//!
//! [`TypedTable`] maps a consumer row type to and from
//! [`DriverRow`] values through the [`TableRow`] trait it implements
//! itself — no proc macros, no struct tags: the [`TableContract`]
//! (schema descriptor plus column whitelist plus CRUD policy) is the
//! source of truth. Reads go through [`crate::driver::DriverPort::execute_query`];
//! writes go through the separate [`MutationPort`], so existing
//! driver implementations keep compiling and each adapter opts into
//! mutation support explicitly. This module never builds SQL text:
//! translating a query specification into engine dialect is the
//! consumer adapter's job.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::marker::PhantomData;

use orion_contracts::{BoxFuture, CallContext, DomainError, ErrorKind};

use crate::driver::{DataValue, DriverRow, GenericInMemoryDriver, tenant_matches};
use crate::lock::{Lock, LockFactory};
use crate::query::{CrudOperation, TableContract};

fn tables_poisoned() -> DomainError {
    DomainError::new(ErrorKind::Internal, "ORION_DATA_LOCK_POISONED", "driver lock poisoned")
}
fn audit_poisoned() -> DomainError {
    DomainError::new(ErrorKind::Internal, "ORION_DATA_LOCK_POISONED", "driver audit lock poisoned")
}
fn tenant_denied() -> DomainError {
    DomainError::new(ErrorKind::Forbidden, "ORION_DATA_TENANT_MISMATCH", "row tenant does not match call context")
}

fn ensure_not_cancelled(ctx: &CallContext) -> Result<(), DomainError> {
    if ctx.cancellation().is_cancelled() {
        return Err(DomainError::new(
            ErrorKind::Cancelled,
            "ORION_DATA_CANCELLED",
            "call context cancelled",
        ));
    }
    Ok(())
}

fn not_found() -> DomainError {
    DomainError::new(ErrorKind::NotFound, "ORION_DATA_NOT_FOUND", "no matching row")
}

/// Row mapping implemented by each consumer model type.
///
/// Invariants the implementation must keep: `contract()` describes
/// the same table `to_row` and `from_row` map; `id_value()` equals
/// `to_row()[id_column()]`; and `id_column()` names a column in
/// `contract().allowed_columns`. The default `"id"` is only safe
/// when the table really carries that column — override it for
/// differently named primary keys, because updates and deletes
/// address rows through it.
pub trait TableRow: Sized {
    /// Returns the contract governing this row type's table.
    fn contract() -> TableContract;

    /// Encodes this row as a driver row keyed by canonical column names.
    fn to_row(&self) -> DriverRow;

    /// Decodes a driver row into this type.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when a required column is missing or
    /// carries an unexpected value type.
    fn from_row(row: &DriverRow) -> Result<Self, DomainError>;

    /// Returns the canonical name of the identity column.
    fn id_column() -> &'static str {
        "id"
    }

    /// Returns this row's identity value for updates and deletes.
    fn id_value(&self) -> DataValue;
}

/// Write-side port a driver adapter implements beside [`crate::driver::DriverPort`].
///
/// Semantics every implementation must keep: the CRUD policy is
/// honored; a row or replacement whose tenant does not match the
/// call context is rejected (`Forbidden`), and matching by identity
/// never crosses tenants (a row of another tenant reports as not
/// found, indistinguishable from absence); a cancelled context
/// aborts before any change; deleting zero rows is `NotFound`;
/// primary-key uniqueness is the engine's concern, so duplicate-id
/// behavior (first match updated, all matches deleted) is defined
/// per implementation and documented by the adapter. The in-memory
/// driver's audit trail is best-effort under lock poisoning, like
/// its soft-delete path, not transactional.
///
/// The in-memory driver implements it as the reference behavior.
/// Concrete adapters implement the same three operations over their
/// engine (their transaction, their dialect); the typed helper is
/// the only caller that knows about row types.
pub trait MutationPort: Send + Sync {
    /// Inserts one row, honoring the table CRUD policy.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when creates are disabled, the call
    /// context is cancelled, the row tenant mismatches, or the
    /// driver fails.
    fn insert<'a>(
        &'a self,
        ctx: &'a CallContext,
        table: &'a TableContract,
        row: DriverRow,
    ) -> BoxFuture<'a, Result<(), DomainError>>;

    /// Replaces the row identified by `id` in `id_column`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`NotFound`) when no row of the call
    /// context's tenant matches, `Forbidden` when the replacement
    /// row belongs to another tenant, plus the policy, cancellation
    /// and driver failures of [`MutationPort::insert`].
    fn update_by_id<'a>(
        &'a self,
        ctx: &'a CallContext,
        table: &'a TableContract,
        id_column: &'a str,
        id: &'a DataValue,
        row: DriverRow,
    ) -> BoxFuture<'a, Result<(), DomainError>>;

    /// Deletes the row identified by `id`, logically when the table
    /// enables soft deletion, returning how many rows were affected.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`NotFound`) when no row of the call
    /// context's tenant matches, plus the policy, cancellation and
    /// driver failures of [`MutationPort::insert`].
    fn delete_by_id<'a>(
        &'a self,
        ctx: &'a CallContext,
        table: &'a TableContract,
        id_column: &'a str,
        id: &'a DataValue,
        deleted_at_ms: i64,
    ) -> BoxFuture<'a, Result<usize, DomainError>>;

    /// Inserts many rows; the default loops [`MutationPort::insert`]
    /// and is **not** atomic — adapters override with transactional
    /// batch semantics when their engine offers them.
    ///
    /// # Errors
    ///
    /// Returns the first insertion error; rows before it stay inserted
    /// under the default implementation.
    fn batch_insert<'a>(
        &'a self,
        ctx: &'a CallContext,
        table: &'a TableContract,
        rows: Vec<DriverRow>,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move {
            for row in rows {
                self.insert(ctx, table, row).await?;
            }
            Ok(())
        })
    }
}

impl<F: LockFactory + 'static> MutationPort for GenericInMemoryDriver<F>
where
    F::Lock<alloc::collections::BTreeMap<String, Vec<DriverRow>>>: Send + Sync,
    F::Lock<Vec<String>>: Send + Sync,
{
    fn insert<'a>(
        &'a self,
        ctx: &'a CallContext,
        table: &'a TableContract,
        row: DriverRow,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move {
            ensure_not_cancelled(ctx)?;
            table.crud_policy.ensure_allowed(CrudOperation::Create)?;
            if !tenant_matches(ctx, &row) {
                return Err(tenant_denied());
            }
            let mut guard = self.tables.lock().map_err(|_poison| tables_poisoned())?;
            guard.entry(table.table_name.clone()).or_default().push(row);
            if table.audit_log {
                let mut log = self.audit_entries.lock().map_err(|_poison| audit_poisoned())?;
                log.push(alloc::format!("insert:{}:1", table.table_name));
            }
            Ok(())
        })
    }

    fn batch_insert<'a>(
        &'a self,
        ctx: &'a CallContext,
        table: &'a TableContract,
        rows: Vec<DriverRow>,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move {
            ensure_not_cancelled(ctx)?;
            table.crud_policy.ensure_allowed(CrudOperation::Create)?;
            // Atomic reference semantics: validate every row before
            // inserting any, then publish the whole batch under one
            // lock acquisition.
            for row in &rows {
                if !tenant_matches(ctx, row) {
                    return Err(tenant_denied());
                }
            }
            let mut guard = self.tables.lock().map_err(|_poison| tables_poisoned())?;
            let slot = guard.entry(table.table_name.clone()).or_default();
            let count = rows.len();
            slot.extend(rows);
            if table.audit_log {
                let mut log = self.audit_entries.lock().map_err(|_poison| audit_poisoned())?;
                for _ in 0..count {
                    log.push(alloc::format!("insert:{}:1", table.table_name));
                }
            }
            Ok(())
        })
    }

    fn update_by_id<'a>(
        &'a self,
        ctx: &'a CallContext,
        table: &'a TableContract,
        id_column: &'a str,
        id: &'a DataValue,
        row: DriverRow,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move {
            ensure_not_cancelled(ctx)?;
            table.crud_policy.ensure_allowed(CrudOperation::Update)?;
            let mut guard = self.tables.lock().map_err(|_poison| tables_poisoned())?;
            let rows = guard.get_mut(&table.table_name).ok_or_else(not_found)?;
            let slot = rows
                .iter_mut()
                .find(|candidate| {
                    candidate.get(id_column) == Some(id) && tenant_matches(ctx, candidate)
                })
                .ok_or_else(not_found)?;
            if !tenant_matches(ctx, &row) {
                return Err(tenant_denied());
            }
            *slot = row;
            if table.audit_log {
                let mut log = self.audit_entries.lock().map_err(|_poison| audit_poisoned())?;
                log.push(alloc::format!("update:{}:1", table.table_name));
            }
            Ok(())
        })
    }

    fn delete_by_id<'a>(
        &'a self,
        ctx: &'a CallContext,
        table: &'a TableContract,
        id_column: &'a str,
        id: &'a DataValue,
        deleted_at_ms: i64,
    ) -> BoxFuture<'a, Result<usize, DomainError>> {
        Box::pin(async move {
            ensure_not_cancelled(ctx)?;
            if table.soft_delete {
                return self.soft_delete_row(ctx, table, id_column, id, deleted_at_ms);
            }
            table.crud_policy.ensure_allowed(CrudOperation::Delete)?;
            let mut guard = self.tables.lock().map_err(|_poison| tables_poisoned())?;
            let rows = guard.get_mut(&table.table_name).ok_or_else(not_found)?;
            let before = rows.len();
            rows.retain(|candidate| {
                !(candidate.get(id_column) == Some(id) && tenant_matches(ctx, candidate))
            });
            let count = before - rows.len();
            if count == 0 {
                return Err(not_found());
            }
            if table.audit_log {
                let mut log = self.audit_entries.lock().map_err(|_poison| audit_poisoned())?;
                log.push(alloc::format!("delete:{}:{count}", table.table_name));
            }
            Ok(count)
        })
    }
}

/// Typed access to one table over a driver.
///
/// Reads need only [`crate::driver::DriverPort`]; writes additionally need
/// [`MutationPort`] on the same driver type. The helper validates
/// the CRUD policy before delegating (and the column whitelist in
/// `get_by`); `list` specifications are validated by query
/// construction and by the driver. Rows map through [`TableRow`]
/// in both directions.
///
/// # Examples
///
/// ```
/// use orion_contracts::{
///     CallContext, CancellationToken, CorrelationId, DomainError, ErrorKind, FieldDescriptor,
///     Presence, PrimitiveKind, ProjectionRole, ReadConsistency, SchemaDescriptor, SchemaNode,
///     Sensitivity, TenantScope, UnknownFieldsPolicy, Uuid,
/// };
/// use orion_data::lock::{Lock, LockFactory, PoisonError};
/// use orion_data::{
///     CrudPolicy, DataValue, DriverRow, GenericInMemoryDriver, TableContract, TableRow,
///     TypedTable,
/// };
/// # use std::future::Future;
/// # use std::pin::pin;
/// # use std::task::{Context, Poll, Waker};
/// # fn poll_once<F: Future>(fut: F) -> F::Output {
/// #     let waker = Waker::noop(); let mut cx = Context::from_waker(waker);
/// #     match pin!(fut).poll(&mut cx) { Poll::Ready(out) => out, Poll::Pending => panic!("pending") }
/// # }
/// struct SpinLock<T> { inner: spin::mutex::SpinMutex<T> }
/// impl<T> Lock<T> for SpinLock<T> {
///     type Guard<'a> = spin::mutex::SpinMutexGuard<'a, T> where Self: 'a;
///     fn new(value: T) -> Self { Self { inner: spin::mutex::SpinMutex::new(value) } }
///     fn lock(&self) -> Result<Self::Guard<'_>, PoisonError> { Ok(self.inner.lock()) }
///     fn try_lock(&self) -> Option<Self::Guard<'_>> { self.inner.try_lock() }
/// }
/// struct SpinFactory;
/// impl LockFactory for SpinFactory { type Lock<T> = SpinLock<T>; }
///
/// static STR_NODE: SchemaNode = SchemaNode::Primitive(PrimitiveKind::Str);
/// static I64_NODE: SchemaNode = SchemaNode::Primitive(PrimitiveKind::I64);
/// static FIELDS: [FieldDescriptor; 2] = [
///     FieldDescriptor { name: "id", alias: None, schema: &I64_NODE, presence: Presence::Required, sensitivity: Sensitivity::Normal, constraints: &[], default_value: None, min_role: ProjectionRole::Public },
///     FieldDescriptor { name: "name", alias: None, schema: &STR_NODE, presence: Presence::Required, sensitivity: Sensitivity::Normal, constraints: &[], default_value: None, min_role: ProjectionRole::Public },
/// ];
/// static SCHEMA: SchemaDescriptor = SchemaDescriptor { name: "items", unknown_fields: UnknownFieldsPolicy::Reject, fields: &FIELDS };
///
/// struct Item { id: i64, name: String }
/// impl TableRow for Item {
///     fn contract() -> TableContract {
///         TableContract { table_name: "items".to_owned(), schema: SchemaNode::Object(&SCHEMA),
///             allowed_columns: vec!["id".to_owned(), "name".to_owned()], soft_delete: false,
///             audit_log: false, crud_policy: CrudPolicy::all() }
///     }
///     fn to_row(&self) -> DriverRow {
///         let mut row = DriverRow::new();
///         row.insert("id".to_owned(), DataValue::I64(self.id));
///         row.insert("name".to_owned(), DataValue::Text(self.name.clone()));
///         row
///     }
///     fn from_row(row: &DriverRow) -> Result<Self, DomainError> {
///         let id = match row.get("id") { Some(DataValue::I64(v)) => *v, _ => return Err(DomainError::new(ErrorKind::InvalidInput, "ITEM_ID", "missing id")) };
///         let name = match row.get("name") { Some(DataValue::Text(v)) => v.clone(), _ => return Err(DomainError::new(ErrorKind::InvalidInput, "ITEM_NAME", "missing name")) };
///         Ok(Item { id, name })
///     }
///     fn id_value(&self) -> DataValue { DataValue::I64(self.id) }
/// }
///
/// let context = CallContext::new(TenantScope::Global, CorrelationId::new(Uuid::from_bytes([9; 16])),
///     CancellationToken::new(), ReadConsistency::Primary, ProjectionRole::Authenticated);
/// let driver = GenericInMemoryDriver::<SpinFactory>::new();
/// let table = TypedTable::<Item, _>::new(driver);
/// let item = Item { id: 1, name: "one".to_owned() };
/// assert!(poll_once(table.insert(&context, &item)).is_ok());
/// let found = poll_once(table.get_by(&context, "id", "1")).expect("query").expect("row present");
/// assert_eq!(found.name, "one");
/// ```
pub struct TypedTable<T, D> {
    driver: D,
    contract: TableContract,
    _marker: PhantomData<fn() -> T>,
}

impl<T, D> fmt::Debug for TypedTable<T, D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TypedTable").finish_non_exhaustive()
    }
}

impl<T, D> Clone for TypedTable<T, D>
where
    D: Clone,
{
    fn clone(&self) -> Self {
        Self {
            driver: self.driver.clone(),
            contract: self.contract.clone(),
            _marker: PhantomData,
        }
    }
}

#[path = "table_ops.rs"]
mod ops;
