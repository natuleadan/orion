//! Host-pattern domain routing: a registrar bound to a host pattern
//! over a sub-router consulted before the parent router.

use std::collections::BTreeMap;
use std::sync::Arc;

use orion_contracts::{BoxFuture, DomainError, OperationOutput};

use super::ext::{RestGroup, join_group_prefix};
use super::{RestRequest, RestRouterInvoker};

impl RestRouterInvoker {
    /// Opens a host-pattern registrar over a fresh sub-router consulted
    /// before this router when the request `Host` matches `host_pattern`.
    /// Handler/domain configuration is inherited as a snapshot at call
    /// time; configure the parent first for constraints to carry over.
    ///
    /// # Panics
    ///
    /// Panics only if the just-pushed sub-router cannot be read
    /// back (unreachable by construction).
    #[must_use]
    pub fn domain(&mut self, host_pattern: &str) -> RestGroup<'_> {
        let mut sub = RestRouterInvoker::new();
        sub.router.inherit_configuration_from(&self.router);
        sub.hooks.clone_from(&self.hooks);
        sub.binders = Arc::clone(&self.binders);
        sub.bind_validator.clone_from(&self.bind_validator);
        sub.app_state.clone_from(&self.app_state);
        self.domain_routes.push((String::from(host_pattern), sub));
        let last = self.domain_routes.last_mut().expect("just pushed");
        RestGroup { invoker: &mut last.1, prefix: String::new(), host_pattern: Some(String::from(host_pattern)) }
    }
}

/// Path-bound registrar: verb methods take only a handler and
/// register it on the bound path, returning `&mut Self` for
/// chaining. Nested chains concatenate paths. Opened via
/// `route_chain` on the invoker or on a group.
pub struct PathRegistrar<'a> {
    invoker: &'a mut RestRouterInvoker,
    prefix: String,
}

impl<'a> PathRegistrar<'a> {
    fn register<F>(&mut self, method: &str, handler: F) -> &mut Self
    where F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>> + Send + Sync + 'static {
        let owned = std::mem::take(self.invoker);
        *self.invoker = owned.route(method, &self.prefix.clone(), handler);
        self
    }

    /// Registers a `GET` handler on the bound path.
    pub fn get<F>(&mut self, handler: F) -> &mut Self
    where F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>> + Send + Sync + 'static { self.register("GET", handler) }

    /// Registers a `POST` handler on the bound path.
    pub fn post<F>(&mut self, handler: F) -> &mut Self
    where F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>> + Send + Sync + 'static { self.register("POST", handler) }

    /// Registers a `PUT` handler on the bound path.
    pub fn put<F>(&mut self, handler: F) -> &mut Self
    where F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>> + Send + Sync + 'static { self.register("PUT", handler) }

    /// Registers a `PATCH` handler on the bound path.
    pub fn patch<F>(&mut self, handler: F) -> &mut Self
    where F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>> + Send + Sync + 'static { self.register("PATCH", handler) }

    /// Registers a `DELETE` handler on the bound path.
    pub fn delete<F>(&mut self, handler: F) -> &mut Self
    where F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>> + Send + Sync + 'static { self.register("DELETE", handler) }

    /// Registers a `HEAD` handler on the bound path.
    pub fn head<F>(&mut self, handler: F) -> &mut Self
    where F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>> + Send + Sync + 'static { self.register("HEAD", handler) }

    /// Registers an `OPTIONS` handler on the bound path.
    pub fn options<F>(&mut self, handler: F) -> &mut Self
    where F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>> + Send + Sync + 'static { self.register("OPTIONS", handler) }

    /// Registers a `QUERY` handler on the bound path.
    pub fn query<F>(&mut self, handler: F) -> &mut Self
    where F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>> + Send + Sync + 'static { self.register("QUERY", handler) }

    /// Registers a `TRACE` handler on the bound path.
    pub fn trace<F>(&mut self, handler: F) -> &mut Self
    where F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>> + Send + Sync + 'static { self.register("TRACE", handler) }

    /// Registers a `CONNECT` handler on the bound path.
    pub fn connect<F>(&mut self, handler: F) -> &mut Self
    where F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>> + Send + Sync + 'static { self.register("CONNECT", handler) }

    /// Opens a nested registrar under an additional path segment.
    #[must_use]
    pub fn route_chain(&mut self, path: &str) -> PathRegistrar<'_> {
        PathRegistrar { invoker: &mut *self.invoker, prefix: join_group_prefix(&self.prefix, path) }
    }

    /// Returns the underlying router invoker.
    #[must_use]
    pub fn finish(self) -> &'a mut RestRouterInvoker {
        self.invoker
    }
}

impl core::fmt::Debug for PathRegistrar<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PathRegistrar").field("prefix", &self.prefix).finish_non_exhaustive()
    }
}

impl RestRouterInvoker {
    /// Opens a path-bound registrar rooted at `path`.
    #[must_use]
    pub fn route_chain(&mut self, path: &str) -> PathRegistrar<'_> {
        PathRegistrar { invoker: self, prefix: String::from(path) }
    }
}

impl RestGroup<'_> {
    /// Opens a path-bound registrar under this group's prefix plus `path`.
    #[must_use]
    pub fn route_chain(&mut self, path: &str) -> PathRegistrar<'_> {
        PathRegistrar { invoker: &mut *self.invoker, prefix: join_group_prefix(&self.prefix, path) }
    }

    /// Registers (or replaces) a named constraint predicate on the
    /// underlying router.
    pub fn register_constraint<F>(&mut self, name: &str, predicate: F) -> &mut Self
    where F: Fn(&str) -> bool + Send + Sync + 'static {
        self.invoker.router.register_constraint(name, predicate);
        self
    }

    /// Registers (or replaces) an argument-aware constraint on the
    /// underlying router.
    pub fn register_constraint_with_args<F>(&mut self, name: &str, predicate: F) -> &mut Self
    where F: Fn(&str, &[String]) -> bool + Send + Sync + 'static {
        self.invoker.router.register_constraint_with_args(name, predicate);
        self
    }

}

/// Matches a host pattern against a `Host` header value, returning
/// captured `:param` labels. Labels are dot-separated; a literal
/// matches case-insensitively, `:name` captures one label, `*`
/// matches one label, and a trailing `*` matches the remaining
/// labels (possibly none). A port suffix on the host is ignored.
pub(super) fn match_host_pattern(pattern: &str, host: &str) -> Option<BTreeMap<String, String>> {
    let host_name = orion_security::parse_host_authority(host).map_or_else(|_e| host.trim().to_string(), |(name, _port)| name);
    let host_labels: Vec<&str> = host_name.trim_end_matches('.').split('.').filter(|label| !label.is_empty()).collect();
    let pattern_labels: Vec<&str> = pattern.trim_end_matches('.').split('.').filter(|label| !label.is_empty()).collect();
    let mut captured = BTreeMap::new();
    let mut host_index = 0_usize;
    for (index, want) in pattern_labels.iter().enumerate() {
        if *want == "*" && index + 1 == pattern_labels.len() {
            return Some(captured);
        }
        let got = host_labels.get(host_index)?;
        if let Some(name) = want.strip_prefix(':') {
            captured.insert(String::from(name), String::from(*got));
        } else if *want != "*" && !want.eq_ignore_ascii_case(got) {
            return None;
        }
        host_index += 1;
    }
    (host_index == host_labels.len()).then_some(captured)
}
