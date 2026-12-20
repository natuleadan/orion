//! Engine-agnostic driver port and in-memory test driver with RLS, role projection, and soft-delete.

use alloc::borrow::ToOwned;
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::fmt;

use crate::lock::{Lock, LockFactory};

use orion_contracts::{
    BoxFuture, CallContext, Decimal, DomainError, ErrorKind, ProjectionRole, ReadConsistency,
    SchemaNode, TenantScope, UnitOfWork, Uuid,
};

use crate::query::{CrudOperation, FilterOp, QuerySpec, SortDirection, TableContract};
use crate::timeout::{QueryDeadline, SharedClock};

#[path = "driver/types.rs"]
mod types;
pub use types::{
    DataValue, DialectMarker, DriverRow, row_bool, row_bytes, row_i64, row_text, row_timestamp_ms,
    row_uuid,
};



use crate::outbox::OutboxRecord;
use crate::uow::GenericInMemoryUnitOfWork;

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

/// Engine-agnostic persistence driver port.
pub trait DriverPort: Send + Sync {
    /// Returns the driver's stable identifier.
    fn driver_name(&self) -> &'static str;

    /// Returns the driver's dialect placeholder marker.
    ///
    /// Defaults to [`DialectMarker::Question`]; adapters whose
    /// engine binds differently override it.
    fn dialect_marker(&self) -> DialectMarker {
        DialectMarker::Question
    }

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
///
/// The lock primitive is injected through `F`, so `no_std` consumers provide
/// their own mutex while hosts keep using [`InMemoryDriver`].
pub struct GenericInMemoryDriver<F: LockFactory> {
    pub(crate) tables: Arc<F::Lock<BTreeMap<String, Vec<DriverRow>>>>,
    replica_tables: Arc<F::Lock<BTreeMap<String, Vec<DriverRow>>>>,
    pub(crate) audit_entries: Arc<F::Lock<Vec<String>>>,
    clock: Option<SharedClock>,
}

impl<F: LockFactory> fmt::Debug for GenericInMemoryDriver<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GenericInMemoryDriver")
            .finish_non_exhaustive()
    }
}

/// Host alias keeping the [`std`] mutex behind the generic driver.
#[cfg(feature = "std")]
pub type InMemoryDriver = GenericInMemoryDriver<crate::lock::StdFactory>;

impl<F: LockFactory> Default for GenericInMemoryDriver<F> {
    fn default() -> Self {
        Self {
            tables: Arc::new(F::Lock::new(BTreeMap::new())),
            replica_tables: Arc::new(F::Lock::new(BTreeMap::new())),
            audit_entries: Arc::new(F::Lock::new(Vec::new())),
            clock: None,
        }
    }
}

impl<F: LockFactory> GenericInMemoryDriver<F> {
    /// Creates an empty in-memory driver.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Injects the millisecond clock measuring `QuerySpec::timeout_ms`.
    #[must_use]
    pub fn with_clock(mut self, clock: SharedClock) -> Self {
        self.clock = Some(clock);
        self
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

    /// Seeds a row into the read-replica store for `ReadConsistency::Replica` tests.
    ///
    /// # Errors
    /// Returns [`DomainError`] if the internal lock is poisoned.
    pub fn insert_replica_row(&self, table_name: &str, row: DriverRow) -> Result<(), DomainError> {
        let mut guard = self.replica_tables.lock().map_err(|_poison| {
            DomainError::new(
                ErrorKind::Internal,
                "ORION_DATA_LOCK_POISONED",
                "driver replica lock poisoned",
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
        if table.audit_log {
            let mut log = self.audit_entries.lock().map_err(|_poison| {
                DomainError::new(
                    ErrorKind::Internal,
                    "ORION_DATA_LOCK_POISONED",
                    "driver audit lock poisoned",
                )
            })?;
            log.push(format!("soft_delete:{}:{count}", table.table_name));
        }
        Ok(count)
    }

    /// Returns recorded audit log entries.
    ///
    /// # Errors
    /// Returns [`DomainError`] if the audit lock is poisoned.
    pub fn audit_snapshot(&self) -> Result<Vec<String>, DomainError> {
        self.audit_entries
            .lock()
            .map(|guard| guard.clone())
            .map_err(|_poison| {
                DomainError::new(
                    ErrorKind::Internal,
                    "ORION_DATA_LOCK_POISONED",
                    "driver audit lock poisoned",
                )
            })
    }
}

impl<F: LockFactory + 'static> DriverPort for GenericInMemoryDriver<F>
where
    F::Lock<BTreeMap<String, Vec<DriverRow>>>: Send + Sync,
    F::Lock<Vec<String>>: Send + Sync,
    F::Lock<Vec<OutboxRecord>>: Send + Sync + 'static,
{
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
            crate::query::validate_keyset_columns(table, spec)?;
            let allow_deleted = spec.include_deleted && ctx.role() == ProjectionRole::Admin;

            let use_replica = ctx.consistency() == ReadConsistency::Replica;
            let replica_guard = if use_replica {
                Some(self.replica_tables.lock().map_err(|_poison| {
                    DomainError::new(
                        ErrorKind::Internal,
                        "ORION_DATA_LOCK_POISONED",
                        "driver replica lock poisoned",
                    )
                })?)
            } else {
                None
            };

            let guard = self.tables.lock().map_err(|_poison| {
                DomainError::new(
                    ErrorKind::Internal,
                    "ORION_DATA_LOCK_POISONED",
                    "driver lock poisoned",
                )
            })?;
            let rows: &[DriverRow] = match &replica_guard {
                Some(replica) => replica
                    .get(&table.table_name)
                    .map_or(&[][..], Vec::as_slice),
                None => guard.get(&table.table_name).map_or(&[][..], Vec::as_slice),
            };

            let deadline = QueryDeadline::start(self.clock.as_ref(), spec.timeout_ms);
            deadline.check()?;
            let mut matched: Vec<DriverRow> = Vec::new();
            for row in rows {
                deadline.check()?;
                let live = !table.soft_delete
                    || allow_deleted
                    || !matches!(row.get("deleted_at"), Some(v) if *v != DataValue::Null);
                if tenant_matches(ctx, row)
                    && live
                    && spec.filters.iter().all(|f| eval_filter(row.get(&f.column), f.op, &f.value))
                    && spec
                        .keyset_after
                        .is_none_or(|after| crate::query::keyset_row_after(row, &after))
                {
                    matched.push(row.clone());
                }
            }

            if spec.keyset_after.is_some() {
                let forced = crate::query::keyset_forced_sorts();
                matched.sort_by(|a, b| compare_rows(a, b, &forced));
            } else if !spec.sorts.is_empty() {
                matched.sort_by(|a, b| compare_rows(a, b, &spec.sorts));
            }

            let start = if spec.keyset_after.is_some() { 0 } else { usize::try_from(spec.effective_offset()).unwrap_or(usize::MAX) };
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
            let uow: Box<dyn UnitOfWork> = Box::new(GenericInMemoryUnitOfWork::<F>::new());
            Ok(uow)
        })
    }
}

pub(crate) fn tenant_matches(ctx: &CallContext, row: &DriverRow) -> bool {
    match ctx.tenant() {
        TenantScope::Global => true,
        TenantScope::Tenant(tid) => {
            row.get("tenant_id") == Some(&DataValue::Text(tid.to_string()))
        }
        _ => false,
    }
}

fn parse_decimal(raw: &str) -> Option<Decimal> {
    let (sign, body) = raw
        .strip_prefix('-')
        .map_or((1_i128, raw), |rest| (-1_i128, rest));
    let (whole, fraction) = body.split_once('.').unwrap_or((body, ""));
    if whole.is_empty() && fraction.is_empty() {
        return None;
    }
    let whole_value: i128 = if whole.is_empty() {
        0
    } else {
        whole.parse().ok()?
    };
    let fraction_value: i128 = if fraction.is_empty() {
        0
    } else {
        fraction.parse().ok()?
    };
    let scale = u8::try_from(fraction.len()).ok()?;
    let factor = 10_i128.checked_pow(u32::from(scale))?;
    let mantissa = whole_value
        .checked_mul(factor)?
        .checked_add(fraction_value)?
        .checked_mul(sign)?;
    Decimal::new(mantissa, scale).ok()
}

fn cmp_decimal_values(left: (i128, u8), right: (i128, u8)) -> Option<Ordering> {
    let lhs = Decimal::new(left.0, left.1).ok()?;
    let rhs = Decimal::new(right.0, right.1).ok()?;
    let scale = lhs.scale().max(rhs.scale());
    let lhs = lhs.checked_rescale(scale).ok()?;
    let rhs = rhs.checked_rescale(scale).ok()?;
    Some(lhs.mantissa().cmp(&rhs.mantissa()))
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
        Some(DataValue::I64(n) | DataValue::Timestamp(n)) => {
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
        Some(DataValue::Uuid(bytes)) => {
            let Ok(rhs) = Uuid::parse_str(raw) else {
                return false;
            };
            let lhs = Uuid::from_bytes(*bytes);
            match op {
                FilterOp::Eq => lhs == rhs,
                FilterOp::Ne => lhs != rhs,
                FilterOp::Gt => lhs > rhs,
                FilterOp::Gte => lhs >= rhs,
                FilterOp::Lt => lhs < rhs,
                FilterOp::Lte => lhs <= rhs,
                FilterOp::Contains => false,
            }
        }
        Some(DataValue::Decimal(value, scale)) => {
            let Some(rhs) = parse_decimal(raw) else {
                return false;
            };
            let Some(ordering) = cmp_decimal_values((*value, *scale), (rhs.mantissa(), rhs.scale()))
            else {
                return false;
            };
            match op {
                FilterOp::Eq => ordering.is_eq(),
                FilterOp::Ne => !ordering.is_eq(),
                FilterOp::Gt => ordering.is_gt(),
                FilterOp::Gte => ordering.is_ge(),
                FilterOp::Lt => ordering.is_lt(),
                FilterOp::Lte => ordering.is_le(),
                FilterOp::Contains => false,
            }
        }
        _ => false,
    }
}

fn compare_rows(a: &DriverRow, b: &DriverRow, sorts: &[crate::query::SortSpec]) -> Ordering {
    for s in sorts {
        let ord = match (a.get(&s.column), b.get(&s.column)) {
            (Some(DataValue::I64(x)), Some(DataValue::I64(y)))
            | (Some(DataValue::Timestamp(x)), Some(DataValue::Timestamp(y))) => x.cmp(y),
            (Some(DataValue::Uuid(x)), Some(DataValue::Uuid(y))) => x.cmp(y),
            (Some(DataValue::Decimal(x, xs)), Some(DataValue::Decimal(y, ys))) => {
                cmp_decimal_values((*x, *xs), (*y, *ys)).unwrap_or(Ordering::Equal)
            }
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

/// Projects one row through the spec selection and per-role schema visibility.
///
/// External drivers that fetch full rows use this shared helper so
/// projection semantics stay identical across engines.
pub fn project_row(
    row: DriverRow,
    ctx: &CallContext,
    table: &TableContract,
    spec: &QuerySpec,
) -> DriverRow {
    let SchemaNode::Object(schema_desc) = table.schema else {
        return DriverRow::new();
    };
    row.into_iter()
        .filter(|(col, _)| {
            let allowed_by_spec = spec.projection.columns.is_empty()
                || spec.projection.columns.iter().any(|c| c == col);
            let allowed_by_role = schema_desc
                .fields
                .iter()
                .find(|f| f.name == col.as_str())
                .is_some_and(|f| f.is_visible_to(ctx.role()));
            allowed_by_spec && allowed_by_role
        })
        .collect()
}
