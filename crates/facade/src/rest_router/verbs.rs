//! Verb convenience wrappers for [`super::RestRouterInvoker`]: each
//! delegates to `route(method, ...)`; `all` registers every standard
//! method in one call.

use orion_contracts::{BoxFuture, DomainError, OperationOutput};

use super::{RestRequest, RestRouterInvoker};

impl RestRouterInvoker {
    /// Registers a `GET` handler for `pattern`.
    #[must_use]
    pub fn get<F>(self, pattern: &str, handler: F) -> Self
    where F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>> + Send + Sync + 'static {
        self.route("GET", pattern, handler)
    }

    /// Registers a `POST` handler for `pattern`.
    #[must_use]
    pub fn post<F>(self, pattern: &str, handler: F) -> Self
    where F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>> + Send + Sync + 'static {
        self.route("POST", pattern, handler)
    }

    /// Registers a `PUT` handler for `pattern`.
    #[must_use]
    pub fn put<F>(self, pattern: &str, handler: F) -> Self
    where F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>> + Send + Sync + 'static {
        self.route("PUT", pattern, handler)
    }

    /// Registers a `PATCH` handler for `pattern`.
    #[must_use]
    pub fn patch<F>(self, pattern: &str, handler: F) -> Self
    where F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>> + Send + Sync + 'static {
        self.route("PATCH", pattern, handler)
    }

    /// Registers a `DELETE` handler for `pattern`.
    #[must_use]
    pub fn delete<F>(self, pattern: &str, handler: F) -> Self
    where F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>> + Send + Sync + 'static {
        self.route("DELETE", pattern, handler)
    }

    /// Registers a `HEAD` handler for `pattern`.
    #[must_use]
    pub fn head<F>(self, pattern: &str, handler: F) -> Self
    where F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>> + Send + Sync + 'static {
        self.route("HEAD", pattern, handler)
    }

    /// Registers a `CONNECT` handler for `pattern`.
    #[must_use]
    pub fn connect<F>(self, pattern: &str, handler: F) -> Self
    where F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>> + Send + Sync + 'static {
        self.route("CONNECT", pattern, handler)
    }

    /// Registers an `OPTIONS` handler for `pattern`.
    #[must_use]
    pub fn options<F>(self, pattern: &str, handler: F) -> Self
    where F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>> + Send + Sync + 'static {
        self.route("OPTIONS", pattern, handler)
    }

    /// Registers a `TRACE` handler for `pattern`.
    #[must_use]
    pub fn trace<F>(self, pattern: &str, handler: F) -> Self
    where F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>> + Send + Sync + 'static {
        self.route("TRACE", pattern, handler)
    }

    /// Registers a `QUERY` handler for `pattern`.
    #[must_use]
    pub fn query<F>(self, pattern: &str, handler: F) -> Self
    where F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>> + Send + Sync + 'static {
        self.route("QUERY", pattern, handler)
    }

    /// Registers (or replaces) a named constraint predicate usable as
    /// `:param{name}` in patterns on this router.
    #[must_use]
    pub fn register_constraint<F>(mut self, name: &str, predicate: F) -> Self
    where F: Fn(&str) -> bool + Send + Sync + 'static {
        self.router.register_constraint(name, predicate);
        self
    }

    /// Registers (or replaces) an argument-aware constraint usable as
    /// `:param{name(args)}` patterns on this router.
    #[must_use]
    pub fn register_constraint_with_args<F>(mut self, name: &str, predicate: F) -> Self
    where F: Fn(&str, &[String]) -> bool + Send + Sync + 'static {
        self.router.register_constraint_with_args(name, predicate);
        self
    }

    /// Registers `handler` for every standard method.
    #[must_use]
    pub fn all<F>(self, pattern: &str, handler: F) -> Self
    where F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>> + Send + Sync + 'static {
        let shared = std::sync::Arc::new(handler);
        let mut invoker = self;
        for method in ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "CONNECT", "OPTIONS", "TRACE", "QUERY"] {
            let shared = std::sync::Arc::clone(&shared);
            invoker = invoker.route(method, pattern, move |request| shared(request));
        }
        invoker
    }
}
