//! Native CQRS dispatch over segregated command and query handlers.
//!
//! Registration is by concrete message type; dispatch is by value.
//! No handler registered is an explicit `NotFound` error, never a
//! silent no-op, so a missing wiring fails at composition time in
//! tests rather than at runtime in production.

use std::any::{Any, TypeId};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use orion_contracts::{BoxFuture, DomainError, ErrorKind};

/// Marker for write-side messages handled by a [`CommandBus`].
pub trait Command: Send + 'static {}

/// Marker for read-side messages handled by a [`QueryBus`].
pub trait Query: Send + 'static {
    /// Response type produced by the handler.
    type Response: Send + 'static;
}

/// Handler for commands of type `C`.
pub trait CommandHandler<C: Command>: Send + Sync {
    /// Handles one command by value.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the command cannot be applied.
    fn handle(&self, command: C) -> BoxFuture<'_, Result<(), DomainError>>;
}

/// Handler for queries of type `Q`.
pub trait QueryHandler<Q: Query>: Send + Sync {
    /// Answers one query by value.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] when the query cannot be answered.
    fn handle(&self, query: Q) -> BoxFuture<'_, Result<Q::Response, DomainError>>;
}

type ErasedCommand = Arc<
    dyn Fn(Box<dyn Any + Send>) -> BoxFuture<'static, Result<(), DomainError>> + Send + Sync,
>;
type ErasedQuery = Arc<
    dyn Fn(Box<dyn Any + Send>) -> BoxFuture<'static, Result<Box<dyn Any + Send>, DomainError>>
        + Send
        + Sync,
>;

/// Registry and dispatcher for [`Command`] handlers by concrete type.
#[derive(Default)]
pub struct CommandBus {
    handlers: Mutex<HashMap<TypeId, ErasedCommand>>,
}

impl CommandBus {
    /// Creates an empty bus.
    #[must_use]
    pub fn new() -> Self {
        Self { handlers: Mutex::new(HashMap::new()) }
    }

    /// Registers `handler` for commands of type `C`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`Conflict`) when a handler for `C`
    /// is already registered (the previous handler stays in place),
    /// or (`Internal`) when the bus lock is poisoned.
    pub fn register<C, H>(&self, handler: Arc<H>) -> Result<(), DomainError>
    where
        C: Command,
        H: CommandHandler<C> + 'static,
    {
        let erased: ErasedCommand = Arc::new(move |any: Box<dyn Any + Send>| {
            let handler = Arc::clone(&handler);
            Box::pin(async move {
                match any.downcast::<C>() {
                    Ok(command) => handler.handle(*command).await,
                    Err(_) => Err(DomainError::new(
                        ErrorKind::Internal,
                        "CQRS_DOWNCAST",
                        "command downcast mismatch",
                    )),
                }
            })
        });
        let mut handlers = self
            .handlers
            .lock()
            .map_err(|_poisoned| {
                DomainError::new(ErrorKind::Internal, "CQRS_BUS_LOCK", "command bus lock poisoned")
            })?;
        if handlers.contains_key(&TypeId::of::<C>()) {
            return Err(DomainError::new(
                ErrorKind::Conflict,
                "CQRS_COMMAND_HANDLER_DUPLICATE",
                "command handler already registered",
            ));
        }
        handlers.insert(TypeId::of::<C>(), erased);
        Ok(())
    }

    /// Dispatches `command` to its registered handler.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`NotFound`) when no handler is
    /// registered for the concrete command type, or the handler error.
    ///
    /// # Panics
    ///
    /// Panics when the bus lock is poisoned.
    pub async fn dispatch<C: Command>(&self, command: C) -> Result<(), DomainError> {
        let handler = {
            let handlers = self.handlers.lock().expect("command bus lock");
            handlers.get(&TypeId::of::<C>()).cloned()
        };
        let Some(handler) = handler else {
            return Err(DomainError::new(
                ErrorKind::NotFound,
                "CQRS_NO_COMMAND_HANDLER",
                "no command handler registered",
            ));
        };
        handler(Box::new(command)).await
    }
}

impl core::fmt::Debug for CommandBus {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let count = self.handlers.lock().map_or(0, |handlers| handlers.len());
        f.debug_struct("CommandBus").field("handlers", &count).finish_non_exhaustive()
    }
}

/// Registry and dispatcher for [`Query`] handlers by concrete type.
#[derive(Default)]
pub struct QueryBus {
    handlers: Mutex<HashMap<TypeId, ErasedQuery>>,
}

impl QueryBus {
    /// Creates an empty bus.
    #[must_use]
    pub fn new() -> Self {
        Self { handlers: Mutex::new(HashMap::new()) }
    }

    /// Registers `handler` for queries of type `Q`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`Conflict`) when a handler for `Q`
    /// is already registered (the previous handler stays in place),
    /// or (`Internal`) when the bus lock is poisoned.
    pub fn register<Q, H>(&self, handler: Arc<H>) -> Result<(), DomainError>
    where
        Q: Query,
        H: QueryHandler<Q> + 'static,
    {
        let erased: ErasedQuery = Arc::new(move |any: Box<dyn Any + Send>| {
            let handler = Arc::clone(&handler);
            Box::pin(async move {
                match any.downcast::<Q>() {
                    Ok(query) => {
                        let response = handler.handle(*query).await?;
                        let boxed: Box<dyn Any + Send> = Box::new(response);
                        Ok(boxed)
                    }
                    Err(_) => Err(DomainError::new(
                        ErrorKind::Internal,
                        "CQRS_DOWNCAST",
                        "query downcast mismatch",
                    )),
                }
            })
        });
        let mut handlers = self
            .handlers
            .lock()
            .map_err(|_poisoned| {
                DomainError::new(ErrorKind::Internal, "CQRS_BUS_LOCK", "query bus lock poisoned")
            })?;
        if handlers.contains_key(&TypeId::of::<Q>()) {
            return Err(DomainError::new(
                ErrorKind::Conflict,
                "CQRS_QUERY_HANDLER_DUPLICATE",
                "query handler already registered",
            ));
        }
        handlers.insert(TypeId::of::<Q>(), erased);
        Ok(())
    }

    /// Dispatches `query` and downcasts the typed response.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`NotFound`) when no handler is
    /// registered for the concrete query type, or the handler error.
    ///
    /// # Panics
    ///
    /// Panics when the bus lock is poisoned.
    pub async fn dispatch<Q: Query>(&self, query: Q) -> Result<Q::Response, DomainError> {
        let handler = {
            let handlers = self.handlers.lock().expect("query bus lock");
            handlers.get(&TypeId::of::<Q>()).cloned()
        };
        let Some(handler) = handler else {
            return Err(DomainError::new(
                ErrorKind::NotFound,
                "CQRS_NO_QUERY_HANDLER",
                "no query handler registered",
            ));
        };
        let response = handler(Box::new(query)).await?;
        match response.downcast::<Q::Response>() {
            Ok(response) => Ok(*response),
            Err(_) => Err(DomainError::new(
                ErrorKind::Internal,
                "CQRS_DOWNCAST",
                "query response downcast mismatch",
            )),
        }
    }
}

impl core::fmt::Debug for QueryBus {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let count = self.handlers.lock().map_or(0, |handlers| handlers.len());
        f.debug_struct("QueryBus").field("handlers", &count).finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use orion_contracts::{BoxFuture, DomainError, ErrorKind};

    use super::{Command, CommandBus, CommandHandler, Query, QueryBus, QueryHandler};

    #[derive(Debug)]
    struct AddStock {
        amount: u64,
    }

    impl Command for AddStock {}

    #[derive(Debug)]
    struct StockLevel {
        _item: String,
    }

    impl Query for StockLevel {
        type Response = u64;
    }

    #[derive(Debug, Default)]
    struct Stock {
        units: AtomicU64,
    }

    impl CommandHandler<AddStock> for Stock {
        fn handle(&self, command: AddStock) -> BoxFuture<'_, Result<(), DomainError>> {
            Box::pin(async move {
                self.units.fetch_add(command.amount, Ordering::Relaxed);
                Ok(())
            })
        }
    }

    impl QueryHandler<StockLevel> for Stock {
        fn handle(&self, _query: StockLevel) -> BoxFuture<'_, Result<u64, DomainError>> {
            Box::pin(async move { Ok(self.units.load(Ordering::Relaxed)) })
        }
    }

    #[tokio::test]
    async fn commands_and_queries_dispatch_by_concrete_type() {
        let stock = Arc::new(Stock::default());
        let commands = CommandBus::new();
        let queries = QueryBus::new();
        commands.register::<AddStock, _>(Arc::clone(&stock)).expect("command handler registers");
        queries.register::<StockLevel, _>(Arc::clone(&stock)).expect("query handler registers");

        commands.dispatch(AddStock { amount: 5 }).await.expect("command handled");
        commands.dispatch(AddStock { amount: 2 }).await.expect("command handled again");
        let level = queries.dispatch(StockLevel { _item: String::from("widgets") }).await.expect("query answered");
        assert_eq!(level, 7, "both commands landed in the read model");
    }

    #[tokio::test]
    async fn duplicate_registration_is_rejected_and_first_handler_stands() {
        let stock = Arc::new(Stock::default());
        let commands = CommandBus::new();
        commands.register::<AddStock, _>(Arc::clone(&stock)).expect("first registration");
        let error = commands
            .register::<AddStock, _>(Arc::clone(&stock))
            .expect_err("duplicate registration rejected");
        assert_eq!(error.kind(), ErrorKind::Conflict, "duplicate is a conflict");
        assert_eq!(error.code(), "CQRS_COMMAND_HANDLER_DUPLICATE", "duplicate code is stable");

        let queries = QueryBus::new();
        queries.register::<StockLevel, _>(Arc::clone(&stock)).expect("first registration");
        let error = queries
            .register::<StockLevel, _>(Arc::clone(&stock))
            .expect_err("duplicate registration rejected");
        assert_eq!(error.code(), "CQRS_QUERY_HANDLER_DUPLICATE", "duplicate code is stable");

        commands.dispatch(AddStock { amount: 4 }).await.expect("first handler still serves");
        assert_eq!(stock.units.load(Ordering::Relaxed), 4, "original handler received the command");
    }

    #[tokio::test]
    async fn unregistered_messages_fail_explicitly() {
        let commands = CommandBus::new();
        let error = commands.dispatch(AddStock { amount: 1 }).await.expect_err("no handler");
        assert_eq!(error.code(), "CQRS_NO_COMMAND_HANDLER", "missing command handler is explicit");

        let queries = QueryBus::new();
        let error = queries
            .dispatch(StockLevel { _item: String::from("widgets") })
            .await
            .expect_err("no handler");
        assert_eq!(error.code(), "CQRS_NO_QUERY_HANDLER", "missing query handler is explicit");
    }
}
