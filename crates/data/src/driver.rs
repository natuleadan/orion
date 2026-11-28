//! Engine-agnostic driver port and in-memory test driver with RLS, role projection, and soft-delete.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use orion_contracts::{
    BoxFuture, CallContext, DomainError, ErrorKind, ProjectionRole, SchemaNode, TenantScope,
    UnitOfWork,
};

use crate::query::{CrudOperation, FilterOp, QuerySpec, SortDirection, TableContract};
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

/// Deterministic in-memory [`DriverPort`] enforcing RLS, role projection, soft-delete, and sorting.
#[derive(Debug, Default)]
pub struct InMemoryDriver {
    tables: Arc<Mutex<BTreeMap<String, Vec<DriverRow>>>>,
    audit_entries: Arc<Mutex<Vec<String>>>,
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
        let mut guard = self.tables.lock().map_err(|_poison| {
            DomainError::new(
                ErrorKind::Internal,
                "ORION_DATA_LOCK_POISONED",
                "driver lock poisoned",
            )
        })?;
        guard.entry(table_name.to_owned()).or_default().push(row);
        Ok(())
    }

    /// Soft-deletes matching rows (or rejects if `CrudOperation::Delete` is disabled) and records audit.
    ///
    /// # Errors
    /// Returns [`DomainError`] on disabled delete or lock poisoning.
    pub fn soft_delete_row(
        &self,
        ctx: &CallContext,
        table: &TableContract,
        id_col: &str,
        id_val: &DataValue,
        deleted_at_ms: i64,
    ) -> Result<usize, DomainError> {
        table.crud_policy.ensure_allowed(CrudOperation::Delete)?;
        let mut guard = self.tables.lock().map_err(|_poison| {
            DomainError::new(
                ErrorKind::Internal,
                "ORION_DATA_LOCK_POISONED",
                "driver lock poisoned",
            )
        })?;
        let mut count = 0_usize;
        if let Some(rows) = guard.get_mut(&table.table_name) {
            for row in rows {
                if !tenant_matches(ctx, row) {
                    continue;
                }
                if row.get(id_col) == Some(id_val) {
                    row.insert(String::from("deleted_at"), DataValue::I64(deleted_at_ms));
                    count += 1;
                }
            }
        }
        if count == 0 {
            return Err(DomainError::new(
                ErrorKind::NotFound,
                "ORION_DATA_NOT_FOUND",
                "no matching row to delete",
            ));
        }
        if table.audit_log
            && let Ok(mut log) = self.audit_entries.lock()
        {
            log.push(format!("soft_delete:{}:{count}", table.table_name));
        }
        Ok(count)
    }

    /// Returns recorded audit log entries.
    #[must_use]
    pub fn audit_snapshot(&self) -> Vec<String> {
        self.audit_entries
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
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
            let _consistency = ctx.consistency();
            let allow_deleted = spec.include_deleted && ctx.role() == ProjectionRole::Admin;

            let guard = self.tables.lock().map_err(|_poison| {
                DomainError::new(
                    ErrorKind::Internal,
                    "ORION_DATA_LOCK_POISONED",
                    "driver lock poisoned",
                )
            })?;
            let rows = guard.get(&table.table_name).map_or(&[][..], Vec::as_slice);

            let mut matched: Vec<DriverRow> = rows
                .iter()
                .filter(|row| tenant_matches(ctx, row))
                .filter(|row| {
                    if !table.soft_delete || allow_deleted {
                        return true;
                    }
                    !matches!(row.get("deleted_at"), Some(v) if *v != DataValue::Null)
                })
                .filter(|row| spec.filters.iter().all(|f| eval_filter(row.get(&f.column), f.op, &f.value)))
                .cloned()
                .collect();

            if !spec.sorts.is_empty() {
                matched.sort_by(|a, b| compare_rows(a, b, &spec.sorts));
            }

            let start = usize::try_from(spec.effective_offset()).unwrap_or(usize::MAX);
            let limit = usize::try_from(spec.effective_limit()).unwrap_or(usize::MAX);
            let projected = matched
                .into_iter()
                .skip(start)
                .take(limit)
                .map(|row| project_row(row, ctx, table, spec))
                .collect();
            Ok(projected)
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

fn tenant_matches(ctx: &CallContext, row: &DriverRow) -> bool {
    match ctx.tenant() {
        TenantScope::Global => true,
        TenantScope::Tenant(tid) => {
            row.get("tenant_id") == Some(&DataValue::Text(tid.to_string()))
        }
        _ => false,
    }
}

fn eval_filter(cell: Option<&DataValue>, op: FilterOp, raw: &str) -> bool {
    match cell {
        Some(DataValue::Text(s)) => match op {
            FilterOp::Eq => s == raw,
            FilterOp::Ne => s != raw,
            FilterOp::Gt => s.as_str() > raw,
            FilterOp::Gte => s.as_str() >= raw,
            FilterOp::Lt => s.as_str() < raw,
            FilterOp::Lte => s.as_str() <= raw,
            FilterOp::Contains => s.contains(raw),
        },
        Some(DataValue::I64(n)) => {
            let Ok(rhs) = raw.parse::<i64>() else {
                return false;
            };
            match op {
                FilterOp::Eq => *n == rhs,
                FilterOp::Ne => *n != rhs,
                FilterOp::Gt => *n > rhs,
                FilterOp::Gte => *n >= rhs,
                FilterOp::Lt => *n < rhs,
                FilterOp::Lte => *n <= rhs,
                FilterOp::Contains => false,
            }
        }
        Some(DataValue::Decimal(v, _scale)) => {
            let Ok(rhs) = raw.parse::<i128>() else {
                return false;
            };
            match op {
                FilterOp::Eq => *v == rhs,
                FilterOp::Ne => *v != rhs,
                FilterOp::Gt => *v > rhs,
                FilterOp::Gte => *v >= rhs,
                FilterOp::Lt => *v < rhs,
                FilterOp::Lte => *v <= rhs,
                FilterOp::Contains => false,
            }
        }
        _ => false,
    }
}

fn compare_rows(a: &DriverRow, b: &DriverRow, sorts: &[crate::query::SortSpec]) -> Ordering {
    for s in sorts {
        let ord = match (a.get(&s.column), b.get(&s.column)) {
            (Some(DataValue::I64(x)), Some(DataValue::I64(y))) => x.cmp(y),
            (Some(DataValue::Decimal(x, _)), Some(DataValue::Decimal(y, _))) => x.cmp(y),
            (Some(DataValue::Text(x)), Some(DataValue::Text(y))) => x.cmp(y),
            (Some(_), None) => Ordering::Greater,
            (None, Some(_)) => Ordering::Less,
            _ => Ordering::Equal,
        };
        if ord != Ordering::Equal {
            return match s.direction {
                SortDirection::Asc => ord,
                SortDirection::Desc => ord.reverse(),
            };
        }
    }
    Ordering::Equal
}

fn project_row(
    row: DriverRow,
    ctx: &CallContext,
    table: &TableContract,
    spec: &QuerySpec,
) -> DriverRow {
    let SchemaNode::Object(schema_desc) = table.schema else {
        return row;
    };
    row.into_iter()
        .filter(|(col, _)| {
            let allowed_by_spec = spec.projection.columns.is_empty()
                || spec.projection.columns.iter().any(|c| c == col);
            let allowed_by_role = schema_desc
                .fields
                .iter()
                .find(|f| f.name == col.as_str())
                .is_none_or(|f| f.is_visible_to(ctx.role()));
            allowed_by_spec && allowed_by_role
        })
        .collect()
}
