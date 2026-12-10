//! Typed table operations: validated reads and policy-checked mutations.

use alloc::string::String;
use alloc::vec::Vec;

use orion_contracts::{CallContext, DomainError, ErrorKind};

use crate::driver::{DataValue, DriverPort};
use core::marker::PhantomData;

use crate::query::{CrudOperation, FilterExpr, FilterOp, QuerySpec, TableContract};

use super::{MutationPort, TableRow, TypedTable};

impl<T, D> TypedTable<T, D>
where
    T: TableRow,
    D: DriverPort,
{
    /// Creates a typed table over `driver` using `T::contract()`.
    #[must_use]
    pub fn new(driver: D) -> Self {
        Self { driver, contract: T::contract(), _marker: PhantomData }
    }

    /// Creates a typed table over `driver`, overriding only the CRUD
    /// policy, soft-deletion behavior, and audit flag from `overrides`.
    ///
    /// Table name, schema, and allowed columns always come from
    /// `T::contract()`, so a mismatched contract can never silently
    /// point this row type at another table.
    #[must_use]
    pub fn with_contract(driver: D, overrides: &TableContract) -> Self {
        let mut contract = T::contract();
        contract.crud_policy = overrides.crud_policy;
        contract.soft_delete = overrides.soft_delete;
        contract.audit_log = overrides.audit_log;
        Self { driver, contract, _marker: PhantomData }
    }

    fn ensure_id_column_whitelisted(&self) -> Result<(), DomainError> {
        if self.contract.allowed_columns.iter().any(|allowed| allowed.as_str() == T::id_column()) {
            Ok(())
        } else {
            Err(DomainError::new(
                ErrorKind::InvalidInput,
                "ORION_DATA_ID_COLUMN_NOT_ALLOWED",
                "id column is not in the table contract",
            ))
        }
    }

    /// Returns the governing table contract.
    #[must_use]
    pub fn contract(&self) -> &TableContract {
        &self.contract
    }

    /// Returns the underlying driver.
    #[must_use]
    pub fn driver(&self) -> &D {
        &self.driver
    }

    /// Lists rows matching `spec`, decoded into `T`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when reads are disabled by policy, the
    /// driver fails, or a row cannot be decoded.
    pub async fn list(
        &self,
        ctx: &CallContext,
        spec: &QuerySpec,
    ) -> Result<Vec<T>, DomainError> {
        self.contract.crud_policy.ensure_allowed(CrudOperation::Read)?;
        let rows = self.driver.execute_query(ctx, &self.contract, spec).await?;
        rows.iter().map(T::from_row).collect()
    }

    /// Lists rows with an advisory timeout budget in the spec.
    ///
    /// The budget travels in `QuerySpec::timeout_ms` (zero-copy clone
    /// with the field set); driver adapters enforce it and surface
    /// expiry as a typed error. Mirrors [`TypedTable::list`].
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when reads are disabled or the driver fails.
    pub async fn list_with_timeout(
        &self,
        ctx: &CallContext,
        spec: &QuerySpec,
        timeout_ms: u64,
    ) -> Result<Vec<T>, DomainError> {
        let mut bounded = spec.clone();
        bounded.timeout_ms = timeout_ms;
        self.list(ctx, &bounded).await
    }

    /// Returns the first row whose `column` equals `value`, if any.
    ///
    /// `column` must be a canonical `snake_case` name already in the
    /// contract whitelist (no camel translation happens here), and
    /// `value` uses the driver's text-coercion filter semantics.
    /// "First" means first in driver-returned order for a limit-1
    /// specification; only that row is decoded, so undecodable rows
    /// the driver returns beyond it cannot fail this lookup.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when `column` is not in the contract
    /// whitelist, reads are disabled, or the driver fails.
    pub async fn get_by(
        &self,
        ctx: &CallContext,
        column: &str,
        value: &str,
    ) -> Result<Option<T>, DomainError> {
        if !self.contract.allowed_columns.iter().any(|allowed| allowed.as_str() == column) {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "ORION_DATA_FIELD_NOT_WHITELISTED",
                "column is not in the table contract",
            ));
        }
        self.contract.crud_policy.ensure_allowed(CrudOperation::Read)?;
        let mut spec = QuerySpec::new(1, 0);
        spec.filters.push(FilterExpr {
            column: String::from(column),
            op: FilterOp::Eq,
            value: String::from(value),
        });
        let rows = self.driver.execute_query(ctx, &self.contract, &spec).await?;
        rows.into_iter().next().map(|row| T::from_row(&row)).transpose()
    }
}

impl<T, D> TypedTable<T, D>
where
    T: TableRow,
    D: DriverPort + MutationPort,
{
    /// Inserts `row` through the mutation port.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when creates are disabled by policy
    /// or the driver fails.
    pub async fn insert(&self, ctx: &CallContext, row: &T) -> Result<(), DomainError> {
        self.contract.crud_policy.ensure_allowed(CrudOperation::Create)?;
        self.driver.insert(ctx, &self.contract, row.to_row()).await
    }

    /// Replaces the row identified by `row`'s own identity value.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the id column is not in the
    /// contract whitelist, updates are disabled, no row matches, or
    /// the driver fails.
    pub async fn update_by_id(&self, ctx: &CallContext, row: &T) -> Result<(), DomainError> {
        self.ensure_id_column_whitelisted()?;
        self.contract.crud_policy.ensure_allowed(CrudOperation::Update)?;
        self.driver
            .update_by_id(ctx, &self.contract, T::id_column(), &row.id_value(), row.to_row())
            .await
    }

    /// Deletes the row identified by `id`; soft when the contract
    /// enables soft deletion, physical otherwise.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the id column is not in the
    /// contract whitelist, deletes are disabled, no row matches, or
    /// the driver fails.
    pub async fn delete_by_id(
        &self,
        ctx: &CallContext,
        id: &DataValue,
        deleted_at_ms: i64,
    ) -> Result<usize, DomainError> {
        self.ensure_id_column_whitelisted()?;
        self.contract.crud_policy.ensure_allowed(CrudOperation::Delete)?;
        self.driver
            .delete_by_id(ctx, &self.contract, T::id_column(), id, deleted_at_ms)
            .await
    }

    /// Returns the driver's dialect placeholder marker.
    #[must_use]
    pub fn dialect_marker(&self) -> crate::driver::DialectMarker {
        self.driver.dialect_marker()
    }

    /// Inserts many rows through the mutation port.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when creates are disabled by policy
    /// or the driver fails (batch atomicity is the driver's).
    pub async fn batch_insert(&self, ctx: &CallContext, rows: &[T]) -> Result<(), DomainError> {
        self.contract.crud_policy.ensure_allowed(CrudOperation::Create)?;
        let driver_rows = rows.iter().map(T::to_row).collect();
        self.driver.batch_insert(ctx, &self.contract, driver_rows).await
    }

    /// Inserts `row`, or replaces the existing row with the same identity.
    ///
    /// Existence is probed through the driver; the matching branch
    /// then enforces its CRUD policy. Adapters needing transactional
    /// upsert override at the driver level.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the id column is not whitelisted,
    /// the identity value cannot be rendered as a filter, the
    /// matching branch's policy denies, or the driver fails.
    pub async fn upsert(&self, ctx: &CallContext, row: &T) -> Result<(), DomainError> {
        self.ensure_id_column_whitelisted()?;
        let id_text = id_filter_text(&row.id_value()).ok_or_else(|| {
            DomainError::new(
                ErrorKind::InvalidInput,
                "ORION_DATA_UPSERT_ID_UNSUPPORTED",
                "identity value cannot be rendered as a filter",
            )
        })?;
        let mut spec = QuerySpec::new(1, 0);
        spec.filters.push(FilterExpr {
            column: String::from(T::id_column()),
            op: FilterOp::Eq,
            value: id_text,
        });
        let existing = self.driver.execute_query(ctx, &self.contract, &spec).await?;
        if existing.is_empty() {
            self.insert(ctx, row).await
        } else {
            self.update_by_id(ctx, row).await
        }
    }

    /// Adds `delta` to the signed-integer `column` of the row identified by `id`.
    ///
    /// Read-modify-write is **not atomic**: concurrent increments on
    /// the same row can lose updates. Adapters needing atomic
    /// increment override at the driver level (mirrors the `upsert`
    /// transactional boundary note).
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when either column is not whitelisted,
    /// updates are disabled, the row is missing, the column is not a
    /// signed integer, the addition overflows, or the driver fails.
    pub async fn increment(
        &self,
        ctx: &CallContext,
        id: &DataValue,
        column: &str,
        delta: i64,
    ) -> Result<(), DomainError> {
        self.ensure_id_column_whitelisted()?;
        if !self.contract.allowed_columns.iter().any(|allowed| allowed.as_str() == column) {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "ORION_DATA_FIELD_NOT_WHITELISTED",
                "column is not in the table contract",
            ));
        }
        self.contract.crud_policy.ensure_allowed(CrudOperation::Update)?;
        let id_text = id_filter_text(id).ok_or_else(|| {
            DomainError::new(
                ErrorKind::InvalidInput,
                "ORION_DATA_INCREMENT_ID_UNSUPPORTED",
                "identity value cannot be rendered as a filter",
            )
        })?;
        let mut spec = QuerySpec::new(1, 0);
        spec.filters.push(FilterExpr {
            column: String::from(T::id_column()),
            op: FilterOp::Eq,
            value: id_text,
        });
        let rows = self.driver.execute_query(ctx, &self.contract, &spec).await?;
        let current = rows.into_iter().next().ok_or_else(|| {
            DomainError::new(ErrorKind::NotFound, "ORION_DATA_NOT_FOUND", "row not found")
        })?;
        let DataValue::I64(value) = current.get(column).cloned().unwrap_or(DataValue::Null) else {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "ORION_DATA_INCREMENT_NOT_INTEGER",
                "increment column does not hold a signed integer",
            ));
        };
        let updated_value = value.checked_add(delta).ok_or_else(|| {
            DomainError::new(
                ErrorKind::InvalidInput,
                "ORION_DATA_INCREMENT_OVERFLOW",
                "increment overflows i64",
            )
        })?;
        let mut updated = current;
        updated.insert(String::from(column), DataValue::I64(updated_value));
        self.driver
            .update_by_id(ctx, &self.contract, T::id_column(), id, updated)
            .await
    }
}

fn id_filter_text(value: &DataValue) -> Option<String> {
    match value {
        DataValue::Text(text) => Some(text.clone()),
        DataValue::I64(number) => Some(alloc::format!("{number}")),
        DataValue::Bool(flag) => Some(String::from(if *flag { "true" } else { "false" })),
        DataValue::Timestamp(millis) => Some(alloc::format!("{millis}")),
        DataValue::Uuid(bytes) => {
            use core::fmt::Write as _;
            let mut out = String::with_capacity(32);
            for byte in bytes {
                let _ = write!(out, "{byte:02x}");
            }
            Some(out)
        }
        DataValue::Null | DataValue::Decimal(_, _) | DataValue::Bytes(_) => None,
    }
}
