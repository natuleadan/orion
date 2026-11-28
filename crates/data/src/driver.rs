//! Engine-agnostic driver port and in-memory test driver.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use orion_contracts::{BoxFuture, CallContext, DomainError, ErrorKind, UnitOfWork};

use crate::query::{CrudOperation, FilterOp, QuerySpec, TableContract};
use crate::uow::InMemoryUnitOfWork;

/// Engine kind descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DriverKind {
    /// Relational SQL-like engine.
    Relational,
    /// Document store engine.
    Document,
    /// Key-value store engine.
    KeyValue,
}

/// Typed scalar value exchanged with a [`DriverPort`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DataValue {
    /// Null value.
    Null,
    /// Boolean value.
    Bool(bool),
    /// Signed 64-bit integer.
    I64(i64),
    /// Fixed-point decimal (`value`, `scale`).
    Decimal(i128, u8),
    /// UTF-8 text.
    Text(String),
    /// Opaque byte buffer.
    Bytes(Vec<u8>),
}

/// A single row returned by [`DriverPort::execute_query`].
pub type DriverRow = BTreeMap<String, DataValue>;

/// Engine-agnostic persistence driver port.
pub trait DriverPort: Send + Sync {
    /// Returns the driver's stable identifier.
    fn driver_name(&self) -> &'static str;

    /// Returns the driver category.
    fn driver_kind(&self) -> DriverKind;

    /// Executes a validated [`QuerySpec`] within an immutable [`CallContext`].
    fn execute_query<'a>(
        &'a self,
        ctx: &'a CallContext,
        table: &'a TableContract,
        spec: &'a QuerySpec,
    ) -> BoxFuture<'a, Result<Vec<DriverRow>, DomainError>>;

    /// Starts a new [`UnitOfWork`] transaction without storing it inside [`CallContext`].
    fn begin_uow<'a>(
        &'a self,
        ctx: &'a CallContext,
    ) -> BoxFuture<'a, Result<Box<dyn UnitOfWork>, DomainError>>;
}

/// Deterministic in-memory [`DriverPort`] for offline contract tests.
#[derive(Debug, Default)]
pub struct InMemoryDriver {
    tables: Arc<Mutex<BTreeMap<String, Vec<DriverRow>>>>,
}

impl InMemoryDriver {
    /// Creates an empty in-memory driver.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Seeds a row into `table_name` for offline tests.
    ///
    /// # Errors
    /// Returns [`DomainError`] if the internal lock is poisoned.
    pub fn insert_row(&self, table_name: &str, row: DriverRow) -> Result<(), DomainError> {
        let mut guard = self
            .tables
            .lock()
            .map_err(|_poison| {
                DomainError::new(
                    ErrorKind::Internal,
                    "ORION_DATA_LOCK_POISONED",
                    "driver lock poisoned",
                )
            })?;
        guard
            .entry(table_name.to_owned())
            .or_default()
            .push(row);
        Ok(())
    }
}

impl DriverPort for InMemoryDriver {
    fn driver_name(&self) -> &'static str {
        "in-memory"
    }

    fn driver_kind(&self) -> DriverKind {
        DriverKind::Relational
    }

    fn execute_query<'a>(
        &'a self,
        ctx: &'a CallContext,
        table: &'a TableContract,
        spec: &'a QuerySpec,
    ) -> BoxFuture<'a, Result<Vec<DriverRow>, DomainError>> {
        Box::pin(async move {
            if ctx.cancellation().is_cancelled() {
                return Err(DomainError::new(
                    ErrorKind::Cancelled,
                    "ORION_DATA_CANCELLED",
                    "call context cancelled",
                ));
            }
            table.crud_policy.ensure_allowed(CrudOperation::Read)?;

            let guard = self
                .tables
                .lock()
                .map_err(|_poison| {
                DomainError::new(
                    ErrorKind::Internal,
                    "ORION_DATA_LOCK_POISONED",
                    "driver lock poisoned",
                )
            })?;
            let rows = guard
                .get(&table.table_name)
                .map_or(&[][..], Vec::as_slice);

            let mut matched = Vec::new();
            for row in rows {
                let pass = spec.filters.iter().all(|f| match row.get(&f.column) {
                    Some(DataValue::Text(s)) => match f.op {
                        FilterOp::Eq => s == &f.value,
                        FilterOp::Ne => s != &f.value,
                        FilterOp::Contains => s.contains(&f.value),
                        _ => false,
                    },
                    Some(DataValue::I64(n)) => n.to_string() == f.value && f.op == FilterOp::Eq,
                    _ => false,
                });
                if pass {
                    matched.push(row.clone());
                }
            }

            let start = usize::try_from(spec.offset).unwrap_or(usize::MAX);
            let limit = usize::try_from(spec.limit).unwrap_or(usize::MAX);
            Ok(matched.into_iter().skip(start).take(limit).collect())
        })
    }

    fn begin_uow<'a>(
        &'a self,
        ctx: &'a CallContext,
    ) -> BoxFuture<'a, Result<Box<dyn UnitOfWork>, DomainError>> {
        Box::pin(async move {
            if ctx.cancellation().is_cancelled() {
                return Err(DomainError::new(
                    ErrorKind::Cancelled,
                    "ORION_DATA_CANCELLED",
                    "call context cancelled",
                ));
            }
            let uow: Box<dyn UnitOfWork> = Box::new(InMemoryUnitOfWork::new());
            Ok(uow)
        })
    }
}
