//! Pure engine-agnostic data driver decorators: [`ReadOnlyDriver`] and [`QueryBudgetDriver`].
//!
//! Both decorators operate strictly over [`DriverPort`] and [`MutationPort`]
//! without rendering or parsing SQL text (`#![no_std]` + `alloc`).

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use orion_contracts::{BoxFuture, CallContext, DomainError, ErrorKind, UnitOfWork};

use crate::driver::{DataValue, DialectMarker, DriverKind, DriverPort, DriverRow};
use crate::query::{QuerySpec, TableContract};
use crate::table::MutationPort;

fn read_only_error() -> DomainError {
    DomainError::new(
        ErrorKind::MethodNotAllowed,
        "ORION_DATA_READ_ONLY",
        "write operations are disabled on read-only driver",
    )
}

fn budget_exceeded_error() -> DomainError {
    DomainError::new(
        ErrorKind::RateLimited,
        "ORION_DATA_QUERY_BUDGET_EXCEEDED",
        "query operation budget exceeded",
    )
}

/// Decorator forwarding read queries while rejecting all write transactions and mutations.
#[derive(Debug, Clone)]
pub struct ReadOnlyDriver<D> {
    inner: D,
}

impl<D> ReadOnlyDriver<D> {
    /// Wraps `inner` in a read-only guard.
    #[must_use]
    pub const fn new(inner: D) -> Self {
        Self { inner }
    }

    /// Borrows the wrapped driver.
    #[must_use]
    pub const fn inner(&self) -> &D {
        &self.inner
    }
}

impl<D: DriverPort> DriverPort for ReadOnlyDriver<D> {
    fn driver_name(&self) -> &'static str {
        self.inner.driver_name()
    }

    fn dialect_marker(&self) -> DialectMarker {
        self.inner.dialect_marker()
    }

    fn driver_kind(&self) -> DriverKind {
        self.inner.driver_kind()
    }

    fn execute_query<'a>(
        &'a self,
        ctx: &'a CallContext,
        table: &'a TableContract,
        spec: &'a QuerySpec,
    ) -> BoxFuture<'a, Result<Vec<DriverRow>, DomainError>> {
        self.inner.execute_query(ctx, table, spec)
    }

    fn begin_uow<'a>(
        &'a self,
        _ctx: &'a CallContext,
    ) -> BoxFuture<'a, Result<Box<dyn UnitOfWork>, DomainError>> {
        Box::pin(async { Err(read_only_error()) })
    }
}

impl<D: MutationPort> MutationPort for ReadOnlyDriver<D> {
    fn insert<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _table: &'a TableContract,
        _row: DriverRow,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async { Err(read_only_error()) })
    }

    fn update_by_id<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _table: &'a TableContract,
        _id_column: &'a str,
        _id: &'a DataValue,
        _row: DriverRow,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async { Err(read_only_error()) })
    }

    fn delete_by_id<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _table: &'a TableContract,
        _id_column: &'a str,
        _id: &'a DataValue,
        _deleted_at_ms: i64,
    ) -> BoxFuture<'a, Result<usize, DomainError>> {
        Box::pin(async { Err(read_only_error()) })
    }

    fn batch_insert<'a>(
        &'a self,
        _ctx: &'a CallContext,
        _table: &'a TableContract,
        _rows: Vec<DriverRow>,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async { Err(read_only_error()) })
    }
}

/// Per-request / per-scope N+1 query budget decorator backed by lock-free `AtomicUsize` CAS.
///
/// Charges `1` per `execute_query` / single mutation, `rows.len()` atomically per
/// `batch_insert`, and `0` for `begin_uow` so transaction lifecycle cleanup never trips the cap.
#[derive(Debug)]
pub struct QueryBudgetDriver<D> {
    inner: D,
    max_ops: usize,
    used: AtomicUsize,
}

impl<D> QueryBudgetDriver<D> {
    /// Wraps `inner` with an explicit operation ceiling `max_ops`.
    #[must_use]
    pub const fn new(inner: D, max_ops: usize) -> Self {
        Self {
            inner,
            max_ops,
            used: AtomicUsize::new(0),
        }
    }

    /// Returns total operations charged so far.
    #[must_use]
    pub fn used(&self) -> usize {
        self.used.load(Ordering::Acquire)
    }

    /// Returns remaining available operation budget.
    #[must_use]
    pub fn remaining(&self) -> usize {
        self.max_ops.saturating_sub(self.used())
    }

    /// Returns the configured maximum operation budget.
    #[must_use]
    pub const fn limit(&self) -> usize {
        self.max_ops
    }

    fn reserve(&self, cost: usize) -> Result<(), DomainError> {
        if cost == 0 {
            return Ok(());
        }
        let mut current = self.used.load(Ordering::Acquire);
        loop {
            let Some(next) = current.checked_add(cost) else {
                return Err(budget_exceeded_error());
            };
            if next > self.max_ops {
                return Err(budget_exceeded_error());
            }
            match self.used.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(()),
                Err(actual) => current = actual,
            }
        }
    }
}

impl<D: DriverPort> DriverPort for QueryBudgetDriver<D> {
    fn driver_name(&self) -> &'static str {
        self.inner.driver_name()
    }

    fn dialect_marker(&self) -> DialectMarker {
        self.inner.dialect_marker()
    }

    fn driver_kind(&self) -> DriverKind {
        self.inner.driver_kind()
    }

    fn execute_query<'a>(
        &'a self,
        ctx: &'a CallContext,
        table: &'a TableContract,
        spec: &'a QuerySpec,
    ) -> BoxFuture<'a, Result<Vec<DriverRow>, DomainError>> {
        Box::pin(async move {
            self.reserve(1)?;
            self.inner.execute_query(ctx, table, spec).await
        })
    }

    fn begin_uow<'a>(
        &'a self,
        ctx: &'a CallContext,
    ) -> BoxFuture<'a, Result<Box<dyn UnitOfWork>, DomainError>> {
        self.inner.begin_uow(ctx)
    }
}

impl<D: MutationPort> MutationPort for QueryBudgetDriver<D> {
    fn insert<'a>(
        &'a self,
        ctx: &'a CallContext,
        table: &'a TableContract,
        row: DriverRow,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move {
            self.reserve(1)?;
            self.inner.insert(ctx, table, row).await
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
            self.reserve(1)?;
            self.inner.update_by_id(ctx, table, id_column, id, row).await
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
            self.reserve(1)?;
            self.inner
                .delete_by_id(ctx, table, id_column, id, deleted_at_ms)
                .await
        })
    }

    fn batch_insert<'a>(
        &'a self,
        ctx: &'a CallContext,
        table: &'a TableContract,
        rows: Vec<DriverRow>,
    ) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move {
            self.reserve(rows.len())?;
            self.inner.batch_insert(ctx, table, rows).await
        })
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use alloc::boxed::Box;
    use alloc::collections::BTreeMap;
    use alloc::string::{String, ToString as _};
    use core::future::Future;
    use core::task::{Context, Poll, Waker};

    use orion_contracts::{
        CallContext, CancellationToken, CorrelationId, ErrorKind, ProjectionRole, ReadConsistency,
        SchemaDescriptor, SchemaNode, TenantScope, UnknownFieldsPolicy, Uuid,
    };

    use super::{QueryBudgetDriver, ReadOnlyDriver};
    use crate::driver::{DataValue, DriverPort, InMemoryDriver};
    use crate::query::{CrudPolicy, QuerySpec, TableContract};
    use crate::table::MutationPort;

    static USERS_SCHEMA: SchemaDescriptor = SchemaDescriptor {
        name: "users",
        fields: &[],
        unknown_fields: UnknownFieldsPolicy::Reject,
    };

    fn block_ready<F: Future>(fut: F) -> F::Output {
        let mut pinned = Box::pin(fut);
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        match pinned.as_mut().poll(&mut cx) {
            Poll::Ready(out) => out,
            Poll::Pending => panic!("in-memory data future must complete immediately"),
        }
    }

    fn test_ctx() -> CallContext {
        CallContext::new(
            TenantScope::Tenant(Uuid::from_bytes([1; 16])),
            CorrelationId::new(Uuid::from_bytes([2; 16])),
            CancellationToken::new(),
            ReadConsistency::Primary,
            ProjectionRole::Admin,
        )
    }

    fn test_table() -> TableContract {
        TableContract {
            table_name: String::from("users"),
            schema: SchemaNode::Object(&USERS_SCHEMA),
            allowed_columns: alloc::vec![String::from("id"), String::from("tenant_id")],
            soft_delete: false,
            audit_log: false,
            crud_policy: CrudPolicy::all(),
        }
    }

    #[test]
    fn read_only_and_query_budget_guards_enforce_contracts() {
        let ctx = test_ctx();
        let contract = test_table();
        let mut row = BTreeMap::new();
        row.insert(String::from("id"), DataValue::I64(1));
        row.insert(
            String::from("tenant_id"),
            DataValue::Text(Uuid::from_bytes([1; 16]).to_string()),
        );

        let driver1 = InMemoryDriver::new();
        block_ready(driver1.insert(&ctx, &contract, row.clone())).expect("seed row");
        let query = QuerySpec {
            limit: 10,
            ..QuerySpec::default()
        };

        let ro = ReadOnlyDriver::new(driver1);
        assert_eq!(block_ready(ro.execute_query(&ctx, &contract, &query)).expect("read ok").len(), 1);
        match block_ready(ro.begin_uow(&ctx)) {
            Err(err) => assert_eq!(err.kind(), ErrorKind::MethodNotAllowed),
            Ok(_) => panic!("uow must be blocked on read-only driver"),
        }
        assert_eq!(
            block_ready(ro.insert(&ctx, &contract, row.clone()))
                .expect_err("insert blocked")
                .kind(),
            ErrorKind::MethodNotAllowed
        );
        assert_eq!(
            block_ready(ro.batch_insert(&ctx, &contract, alloc::vec![row.clone()]))
                .expect_err("batch blocked")
                .kind(),
            ErrorKind::MethodNotAllowed
        );

        let driver2 = InMemoryDriver::new();
        block_ready(driver2.insert(&ctx, &contract, row.clone())).expect("seed row 2");
        let budgeted = QueryBudgetDriver::new(driver2, 2);
        assert_eq!(budgeted.limit(), 2);
        assert!(block_ready(budgeted.begin_uow(&ctx)).is_ok(), "begin_uow is uncharged");
        assert_eq!(budgeted.used(), 0);
        block_ready(budgeted.batch_insert(&ctx, &contract, alloc::vec![])).expect("empty");
        assert_eq!(budgeted.used(), 0);

        let three = alloc::vec![row.clone(), row.clone(), row];
        assert_eq!(
            block_ready(budgeted.batch_insert(&ctx, &contract, three))
                .expect_err("over-budget batch rejected without charging")
                .kind(),
            ErrorKind::RateLimited
        );
        assert_eq!(budgeted.used(), 0);

        assert!(block_ready(budgeted.execute_query(&ctx, &contract, &query)).is_ok());
        assert!(block_ready(budgeted.execute_query(&ctx, &contract, &query)).is_ok());
        assert_eq!(budgeted.remaining(), 0);
        assert_eq!(
            block_ready(budgeted.execute_query(&ctx, &contract, &query))
                .expect_err("3rd query rejected")
                .kind(),
            ErrorKind::RateLimited
        );
    }
}
