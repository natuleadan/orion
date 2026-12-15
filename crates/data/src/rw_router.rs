//! Read/write splitting router over two [`DriverPort`] instances.

use alloc::boxed::Box;
use alloc::vec::Vec;

use orion_contracts::{BoxFuture, CallContext, DomainError, ReadConsistency, UnitOfWork};

use crate::driver::{DialectMarker, DriverKind, DriverPort, DriverRow};
use crate::query::{QuerySpec, TableContract};

/// Routes reads by [`ReadConsistency`], writes always to the primary.
///
/// The context passes through unchanged; a driver may still apply its own
/// internal primary/replica routing on top of this selection.
pub struct ReadWriteRouter<P, R> {
    primary: P,
    replica: Option<R>,
}

impl<P, R> core::fmt::Debug for ReadWriteRouter<P, R> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ReadWriteRouter")
            .field("has_replica", &self.replica.is_some())
            .finish_non_exhaustive()
    }
}

impl<P, R> ReadWriteRouter<P, R> {
    /// Creates a router with a primary driver and an optional replica driver.
    #[must_use]
    pub fn new(primary: P, replica: Option<R>) -> Self {
        Self { primary, replica }
    }

    /// Creates a router with both drivers present.
    #[must_use]
    pub fn with_replica(primary: P, replica: R) -> Self {
        Self {
            primary,
            replica: Some(replica),
        }
    }
}

impl<P: DriverPort, R: DriverPort> DriverPort for ReadWriteRouter<P, R> {
    fn driver_name(&self) -> &'static str {
        "read-write-router"
    }

    fn dialect_marker(&self) -> DialectMarker {
        self.primary.dialect_marker()
    }

    fn driver_kind(&self) -> DriverKind {
        self.primary.driver_kind()
    }

    fn execute_query<'a>(
        &'a self,
        ctx: &'a CallContext,
        table: &'a TableContract,
        spec: &'a QuerySpec,
    ) -> BoxFuture<'a, Result<Vec<DriverRow>, DomainError>> {
        let replica_read = ctx.consistency() == ReadConsistency::Replica;
        match self.replica.as_ref() {
            Some(replica) if replica_read => replica.execute_query(ctx, table, spec),
            _ => self.primary.execute_query(ctx, table, spec),
        }
    }

    fn begin_uow<'a>(
        &'a self,
        ctx: &'a CallContext,
    ) -> BoxFuture<'a, Result<Box<dyn UnitOfWork>, DomainError>> {
        self.primary.begin_uow(ctx)
    }
}
