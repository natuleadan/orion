//! Safe query specifications, `camelCase` filter translation, and `TableContract`.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use orion_codec::JsonValue;
use orion_contracts::{DomainError, ErrorKind, SchemaNode};

/// Maximum rows allowed per query specification.
pub const MAX_QUERY_LIMIT: u32 = 1_000;
/// Maximum pagination offset allowed per query specification.
pub const MAX_QUERY_OFFSET: u64 = orion_contracts::MAX_OFFSET;

/// Supported filter comparison operators.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FilterOp {

    /// Equality comparison.
    Eq,

    /// Inequality comparison.
    Ne,

    /// Greater than.
    Gt,

    /// Greater than or equal.
    Gte,

    /// Less than.
    Lt,

    /// Less than or equal.
    Lte,

    /// Substring match.
    Contains,
}

/// Validated filter expression against a whitelisted column.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterExpr {

    /// Canonical `snake_case` column name.
    pub column: String,

    /// Comparison operator.
    pub op: FilterOp,

    /// Parameterized string value.
    pub value: String,
}

/// Sort direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SortDirection {

    /// Ascending order.
    Asc,

    /// Descending order.
    Desc,
}

/// Validated sort specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SortSpec {

    /// Canonical `snake_case` column name.
    pub column: String,

    /// Sort direction.
    pub direction: SortDirection,
}

/// Whitelisted column projection.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Projection {

    /// Selected `snake_case` columns.
    pub columns: Vec<String>,
}

/// Selectively disableable CRUD operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CrudOperation {

    /// Create operation.
    Create,

    /// Read operation.
    Read,

    /// Update operation.
    Update,

    /// Delete operation.
    Delete,
}

/// Policy controlling which CRUD operations are enabled on a table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrudPolicy {
    mask: u8,
}

impl CrudPolicy {
    const CREATE_BIT: u8 = 1 << 0;
    const READ_BIT: u8 = 1 << 1;
    const UPDATE_BIT: u8 = 1 << 2;
    const DELETE_BIT: u8 = 1 << 3;


    /// Enables all CRUD operations.
    #[must_use]
    pub const fn all() -> Self {
        Self {
            mask: Self::CREATE_BIT | Self::READ_BIT | Self::UPDATE_BIT | Self::DELETE_BIT,
        }
    }


    /// Creates a policy with explicit per-operation permissions.
    #[must_use]
    pub const fn from_operations(ops: &[CrudOperation]) -> Self {
        let mut mask = 0_u8;
        let mut idx = 0;
        while idx < ops.len() {
            mask |= match ops[idx] {
                CrudOperation::Create => Self::CREATE_BIT,
                CrudOperation::Read => Self::READ_BIT,
                CrudOperation::Update => Self::UPDATE_BIT,
                CrudOperation::Delete => Self::DELETE_BIT,
            };
            idx += 1;
        }
        Self { mask }
    }

    /// Checks whether `op` is permitted, returning `MethodNotAllowed` (`405`) if disabled.
    ///
    /// # Errors
    /// Returns [`DomainError`] with [`ErrorKind::MethodNotAllowed`] when the operation is disabled.
    pub fn ensure_allowed(&self, op: CrudOperation) -> Result<(), DomainError> {
        let bit = match op {
            CrudOperation::Create => Self::CREATE_BIT,
            CrudOperation::Read => Self::READ_BIT,
            CrudOperation::Update => Self::UPDATE_BIT,
            CrudOperation::Delete => Self::DELETE_BIT,
        };
        if (self.mask & bit) != 0 {
            Ok(())
        } else {
            Err(DomainError::new(
                ErrorKind::MethodNotAllowed,
                "ORION_DATA_METHOD_DISABLED",
                "CRUD operation disabled for this table",
            ))
        }
    }
}

impl Default for CrudPolicy {
    fn default() -> Self {
        Self::all()
    }
}

/// Table contract with schema metadata, column whitelist, and lifecycle flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableContract {

    /// Table identifier.
    pub table_name: String,

    /// Structural schema node describing columns.
    pub schema: SchemaNode,

    /// Allowed `snake_case` column names for filtering/sorting/projection.
    pub allowed_columns: Vec<String>,

    /// Enables logical soft-deletion instead of physical delete.
    pub soft_delete: bool,

    /// Enables audit trail emission on mutations.
    pub audit_log: bool,

    /// Per-operation CRUD policy.
    pub crud_policy: CrudPolicy,
}

/// Parameterized, bounds-checked query specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuerySpec {

    /// Validated filter predicates.
    pub filters: Vec<FilterExpr>,

    /// Validated sort clauses.
    pub sorts: Vec<SortSpec>,

    /// Selected columns.
    pub projection: Projection,
    /// Maximum returned rows.
    pub limit: u32,
    /// Pagination offset.
    pub offset: u64,
    /// Include soft-deleted rows (requires `ProjectionRole::Admin`).
    pub include_deleted: bool,
    /// Advisory execution timeout budget in milliseconds (`0` = driver default).
    ///
    /// The driver adapter enforces its own bounds; the typed helper
    /// only carries the budget. Timeout expiry surfaces as a typed
    /// driver error, never as a partial result presented as success.
    pub timeout_ms: u64,
    /// Keyset position: only rows strictly after it are returned.
    pub keyset_after: Option<orion_contracts::KeysetCursor>,
    /// Maximum effective limit (defaults to `MAX_QUERY_LIMIT`).
    pub max_limit: u32,
    /// Maximum effective offset (defaults to `MAX_QUERY_OFFSET`).
    pub max_offset: u64,
}

impl Default for QuerySpec {
    fn default() -> Self {
        Self {
            filters: Vec::new(), sorts: Vec::new(),
            projection: Projection::default(),
            limit: 0,
            offset: 0,
            include_deleted: false, timeout_ms: 0,
            keyset_after: None,
            max_limit: MAX_QUERY_LIMIT,
            max_offset: MAX_QUERY_OFFSET,
        }
    }
}

impl QuerySpec {
    /// Creates a new query specification with bounded `limit` and `offset`.
    #[must_use]
    pub fn new(limit: u32, offset: u64) -> Self {
        Self {
            filters: Vec::new(),
            sorts: Vec::new(),
            projection: Projection::default(),
            limit,
            offset,
            max_limit: MAX_QUERY_LIMIT,
            max_offset: MAX_QUERY_OFFSET,
            include_deleted: false,
            timeout_ms: 0, keyset_after: None,
        }
    }

    /// Replaces the effective limit ceiling (default [`MAX_QUERY_LIMIT`]).
    #[must_use] pub fn with_max_limit(mut self, max_limit: u32) -> Self { self.max_limit = max_limit; self }
    /// Replaces the effective offset ceiling (default [`MAX_QUERY_OFFSET`]).
    #[must_use] pub fn with_max_offset(mut self, max_offset: u64) -> Self { self.max_offset = max_offset; self }

    /// Sets the execution budget in milliseconds (`0` = no limit).
    #[must_use]
    pub const fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = timeout_ms;
        self
    }

    /// Requests inclusion of soft-deleted rows (enforced for `Admin` only).
    #[must_use]
    pub const fn with_include_deleted(mut self) -> Self {
        self.include_deleted = true;
        self
    }

    /// Returns the effective clamped limit (at most `max_limit`).
    #[must_use]
    pub fn effective_limit(&self) -> u32 {
        self.limit.min(self.max_limit)
    }

    /// Returns the effective clamped offset (at most `max_offset`).
    #[must_use]
    pub fn effective_offset(&self) -> u64 {
        self.offset.min(self.max_offset)
    }


    /// Adds a filter using a `camelCase` field name validated against `table.allowed_columns`.
    ///
    /// # Errors
    /// Returns [`DomainError`] if the translated column is not in `table.allowed_columns`.
    pub fn add_camel_filter(
        &mut self,
        table: &TableContract,
        camel_field: &str,
        op: FilterOp,
        value: impl Into<String>,
    ) -> Result<(), DomainError> {
        let column = camel_to_snake_whitelisted(camel_field, &table.allowed_columns)?;
        self.filters.push(FilterExpr {
            column,
            op,
            value: value.into(),
        });
        Ok(())
    }


    /// Adds a sort clause using a `camelCase` field name validated against `table.allowed_columns`.
    ///
    /// # Errors
    /// Returns [`DomainError`] if the translated column is not in `table.allowed_columns`.
    pub fn add_camel_sort(
        &mut self,
        table: &TableContract,
        camel_field: &str,
        direction: SortDirection,
    ) -> Result<(), DomainError> {
        let column = camel_to_snake_whitelisted(camel_field, &table.allowed_columns)?;
        self.sorts.push(SortSpec { column, direction });
        Ok(())
    }


    /// Renders this specification as a [`JsonValue`] for logging, `TestHarness`
    /// fixtures, and driver debugging (never as a SQL string).
    pub fn to_json_value(&self) -> JsonValue {
        let filters = self
            .filters
            .iter()
            .map(|f| {
                let mut obj = BTreeMap::new();
                obj.insert(String::from("column"), JsonValue::String(f.column.clone()));
                obj.insert(
                    String::from("op"),
                    JsonValue::String(String::from(match f.op {
                        FilterOp::Eq => "eq",
                        FilterOp::Ne => "ne",
                        FilterOp::Gt => "gt",
                        FilterOp::Gte => "gte",
                        FilterOp::Lt => "lt",
                        FilterOp::Lte => "lte",
                        FilterOp::Contains => "contains",
                    })),
                );
                obj.insert(String::from("value"), JsonValue::String(f.value.clone()));
                JsonValue::Object(obj)
            })
            .collect();
        let sorts = self
            .sorts
            .iter()
            .map(|s| {
                let mut obj = BTreeMap::new();
                obj.insert(String::from("column"), JsonValue::String(s.column.clone()));
                obj.insert(
                    String::from("direction"),
                    JsonValue::String(String::from(match s.direction {
                        SortDirection::Asc => "asc",
                        SortDirection::Desc => "desc",
                    })),
                );
                JsonValue::Object(obj)
            })
            .collect();
        let mut obj = BTreeMap::new();
        obj.insert(String::from("filters"), JsonValue::Array(filters));
        obj.insert(String::from("sorts"), JsonValue::Array(sorts));
        obj.insert(
            String::from("limit"),
            JsonValue::Integer(i64::from(self.limit)),
        );
        obj.insert(
            String::from("offset"),
            JsonValue::Integer(i64::try_from(self.offset).unwrap_or(i64::MAX)),
        );
        JsonValue::Object(obj)
    }
}

/// Translates a `camelCase` identifier to `snake_case` and verifies it is in `whitelist`.
///
/// Rejects SQL metacharacters, empty strings, and non-whitelisted fields.
///
/// # Errors
/// Returns [`DomainError`] with [`ErrorKind::InvalidInput`] if invalid or not whitelisted.
pub fn camel_to_snake_whitelisted(
    camel: &str,
    whitelist: &[String],
) -> Result<String, DomainError> {
    if camel.is_empty()
        || !camel
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return Err(DomainError::new(
            ErrorKind::InvalidInput,
            "ORION_DATA_INVALID_FIELD",
            "invalid field identifier",
        ));
    }

    let mut snake = String::with_capacity(camel.len() + 4);
    for (idx, ch) in camel.chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if idx > 0 {
                snake.push('_');
            }
            snake.push(ch.to_ascii_lowercase());
        } else {
            snake.push(ch);
        }
    }

    if whitelist.iter().any(|allowed| allowed == &snake) {
        Ok(snake)
    } else {
        Err(DomainError::new(
            ErrorKind::InvalidInput,
            "ORION_DATA_FIELD_NOT_WHITELISTED",
            "field is not in table whitelist",
        ))
    }
}

/// Converts a stored cell to `u64` for keyset comparison. Only
/// `Timestamp` and `I64` cells convert; anything else (including
/// negatives) yields `None` and the row is excluded.
pub(crate) fn keyset_cell_u64(value: Option<&crate::driver::DataValue>) -> Option<u64> {
    match value {
        Some(crate::driver::DataValue::Timestamp(raw) | crate::driver::DataValue::I64(raw)) => {
            u64::try_from(*raw).ok()
        }
        _ => None,
    }
}

/// Whether `row` sorts strictly after `after` lexicographically on
/// `(created_at, id)`; rows missing either column never match.
pub(crate) fn keyset_row_after(
    row: &crate::driver::DriverRow,
    after: &orion_contracts::KeysetCursor,
) -> bool {
    let created_at = keyset_cell_u64(row.get("created_at"));
    let id = keyset_cell_u64(row.get("id"));
    match (created_at, id) {
        (Some(created), Some(row_id)) => (created, row_id) > (after.created_at, after.id),
        _ => false,
    }
}

/// Validates that keyset pagination columns are allowed by the contract.
///
/// # Errors
///
/// Returns `ORION_DATA_KEYSET_COLUMNS` when `created_at` or `id` is not
/// an allowed column.
pub(crate) fn validate_keyset_columns(
    table: &crate::TableContract,
    spec: &QuerySpec,
) -> Result<(), orion_contracts::DomainError> {
    if spec.keyset_after.is_some()
        && !(table.allowed_columns.contains(&String::from("created_at"))
            && table.allowed_columns.contains(&String::from("id")))
    {
        return Err(orion_contracts::DomainError::new(
            orion_contracts::ErrorKind::InvalidInput,
            "ORION_DATA_KEYSET_COLUMNS",
            "keyset pagination requires created_at and id columns",
        ));
    }
    Ok(())
}

/// Forced ascending `(created_at, id)` ordering for keyset pages.
pub(crate) fn keyset_forced_sorts() -> [SortSpec; 2] {
    [
        SortSpec { column: String::from("created_at"), direction: crate::query::SortDirection::Asc },
        SortSpec { column: String::from("id"), direction: crate::query::SortDirection::Asc },
    ]
}
