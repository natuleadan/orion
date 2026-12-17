//! Code-first REST router implementing [`OperationInvoker`] over [`orion_transport_rest::Router`].

use std::collections::BTreeMap;
use std::sync::Arc;

use orion_contracts::{
    BoxFuture, CallContext, DomainError, ErrorKind, OperationCall, OperationInvoker,
    OperationOutput,
};
use orion_transport_rest::Router;
use orion_transport_rest::router::RouteResolution;

use crate::extractors::CallExtractor;

/// Handler input carrying matched `:param` captures, query parameters, and headers.
#[derive(Debug)]
pub struct RestRequest<'a> {
    /// Execution context for the current invocation.
    pub ctx: &'a CallContext,
    /// Raw operation call envelope.
    pub call: &'a OperationCall,
    /// Path parameters captured by the router (`:id`, `*rest`, etc.).
    pub params: BTreeMap<String, String>,
    /// Query parameters extracted from the request URI.
    pub query: BTreeMap<String, String>,
    /// Normalized lowercase HTTP headers propagated from dispatch.
    pub headers: BTreeMap<String, String>,
    /// Raw request payload bytes.
    pub body: &'a [u8],
}

impl RestRequest<'_> {
    /// Returns a captured path parameter by name.
    #[must_use]
    pub fn param(&self, name: &str) -> Option<&str> {
        self.params.get(name).map(String::as_str)
    }

    /// Returns a query parameter by name.
    #[must_use]
    pub fn query_param(&self, name: &str) -> Option<&str> {
        self.query.get(name).map(String::as_str)
    }

    /// Returns an inbound header by case-insensitive name.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Runs a [`CallExtractor`] extractor over this request's context, call, and headers.
    ///
    /// # Errors
    ///
    /// Propagates any [`DomainError`] returned by `T::from_call`.
    pub fn extract<T: CallExtractor>(&self) -> Result<T, DomainError> {
        T::from_call(self.ctx, self.call, &self.headers)
    }
}

type BoxRestHandler = Arc<
    dyn for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>>
        + Send
        + Sync,
>;

/// Code-first REST router bridging HTTP dispatch, path parameters, and [`CallExtractor`].
#[derive(Clone)]
pub struct RestRouterInvoker {
    router: Router<BoxRestHandler>,
    declared: Vec<(String, String)>,
}

impl Default for RestRouterInvoker {
    fn default() -> Self {
        Self {
            router: Router::new(),
            declared: Vec::new(),
        }
    }
}

impl core::fmt::Debug for RestRouterInvoker {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("RestRouterInvoker")
            .field("routes", &self.declared.len())
            .finish_non_exhaustive()
    }
}

impl RestRouterInvoker {
    /// Creates an empty REST router invoker.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an async handler for `(method, pattern)` (e.g. `"GET"`, `"/users/:id"`).
    #[must_use]
    pub fn route<F>(mut self, method: &str, pattern: &str, handler: F) -> Self
    where
        F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>>
            + Send
            + Sync
            + 'static,
    {
        let upper = method.to_ascii_uppercase();
        self.declared.push((upper.clone(), String::from(pattern)));
        self.router.add_route(&upper, pattern, Arc::new(handler));
        self
    }

    /// Registers a `GET` handler for `pattern`.
    #[must_use]
    pub fn get<F>(self, pattern: &str, handler: F) -> Self
    where
        F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>>
            + Send
            + Sync
            + 'static,
    {
        self.route("GET", pattern, handler)
    }

    /// Registers a `POST` handler for `pattern`.
    #[must_use]
    pub fn post<F>(self, pattern: &str, handler: F) -> Self
    where
        F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>>
            + Send
            + Sync
            + 'static,
    {
        self.route("POST", pattern, handler)
    }

    /// Registers a `PUT` handler for `pattern`.
    #[must_use]
    pub fn put<F>(self, pattern: &str, handler: F) -> Self
    where
        F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>>
            + Send
            + Sync
            + 'static,
    {
        self.route("PUT", pattern, handler)
    }

    /// Registers a `PATCH` handler for `pattern`.
    #[must_use]
    pub fn patch<F>(self, pattern: &str, handler: F) -> Self
    where
        F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>>
            + Send
            + Sync
            + 'static,
    {
        self.route("PATCH", pattern, handler)
    }

    /// Registers a `DELETE` handler for `pattern`.
    #[must_use]
    pub fn delete<F>(self, pattern: &str, handler: F) -> Self
    where
        F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>>
            + Send
            + Sync
            + 'static,
    {
        self.route("DELETE", pattern, handler)
    }

    /// Returns declared `(method, pattern)` pairs in registration order.
    #[must_use]
    pub fn routes(&self) -> &[(String, String)] {
        &self.declared
    }
}

fn split_operation(operation: &str) -> (&str, &str, &str) {
    let (method, target) = operation
        .split_once(' ')
        .map_or(("GET", operation), |(m, p)| (m, p));
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    (method, path, query)
}

fn extract_headers_and_query(
    metadata: &BTreeMap<String, String>,
    raw_query: &str,
) -> (BTreeMap<String, String>, BTreeMap<String, String>) {
    let mut headers = BTreeMap::new();
    let mut query = BTreeMap::new();
    for (k, v) in metadata {
        if let Some(hdr) = k.strip_prefix("http.header.") {
            headers.insert(String::from(hdr), v.clone());
        } else if k != "traceparent" && k != "tracestate" {
            query.insert(k.clone(), v.clone());
        }
    }
    if !raw_query.is_empty() {
        for pair in raw_query.split('&').filter(|part| !part.is_empty()) {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            if !k.is_empty() {
                query.entry(String::from(k)).or_insert_with(|| String::from(v));
            }
        }
    }
    (headers, query)
}

impl OperationInvoker for RestRouterInvoker {
    fn invoke<'a>(
        &'a self,
        ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            let (method, path, raw_query) = split_operation(&call.operation);
            let Ok(matched) = self.router.match_route_checked(method, path) else {
                return Err(DomainError::new(
                    ErrorKind::InvalidInput,
                    "REST_BAD_REQUEST",
                    "invalid path parameter encoding",
                ));
            };
            if let Some(matched) = matched {
                let (headers, query) = extract_headers_and_query(&call.metadata, raw_query);
                let req = RestRequest {
                    ctx,
                    call: &call,
                    params: matched.params,
                    query,
                    headers,
                    body: &call.payload,
                };
                return (matched.handler)(req).await;
            }
            match self.router.resolve(method, path) {
                RouteResolution::HeadFallback => {
                    if let Some(matched) = self.router.match_route("GET", path) {
                        let (headers, query) = extract_headers_and_query(&call.metadata, raw_query);
                        let req = RestRequest {
                            ctx,
                            call: &call,
                            params: matched.params,
                            query,
                            headers,
                            body: &call.payload,
                        };
                        let mut out = (matched.handler)(req).await?;
                        let len = out.payload.len().to_string();
                        if !out
                            .metadata
                            .keys()
                            .any(|key| key.eq_ignore_ascii_case("content-length"))
                        {
                            out.metadata.insert(String::from("content-length"), len);
                        }
                        out.payload.clear();
                        return Ok(out);
                    }
                    Err(DomainError::new(
                        ErrorKind::NotFound,
                        "REST_ROUTE_NOT_FOUND",
                        "no route matched the requested path",
                    ))
                }
                RouteResolution::MethodNotAllowed { allow } => Ok(OperationOutput {
                    status: 405,
                    payload: Vec::new(),
                    metadata: BTreeMap::from([(String::from("allow"), allow)]),
                }),
                RouteResolution::BadRequest => Err(DomainError::new(
                    ErrorKind::InvalidInput,
                    "REST_BAD_REQUEST",
                    "invalid path parameter encoding",
                )),
                _ => Err(DomainError::new(
                    ErrorKind::NotFound,
                    "REST_ROUTE_NOT_FOUND",
                    "no route matched the requested path",
                )),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::RestRouterInvoker;
    use orion_contracts::{
        CallContext, CorrelationId, OperationCall, OperationInvoker, OperationOutput,
        ProjectionRole, ReadConsistency, TenantScope,
    };
    use std::collections::BTreeMap;

    fn context() -> CallContext {
        CallContext::new(
            TenantScope::Global,
            CorrelationId::new(orion_contracts::Uuid::from_bytes([1; 16])),
            orion_contracts::CancellationToken::new(),
            ReadConsistency::Primary,
            ProjectionRole::Public,
        )
    }

    fn call(operation: &str) -> OperationCall {
        OperationCall {
            operation: String::from(operation),
            payload: Vec::new(),
            metadata: BTreeMap::new(),
        }
    }

    #[tokio::test]
    async fn wrong_method_returns_405_with_allow_metadata() {
        let router = RestRouterInvoker::new().get("/orders/:id", |_req| {
            Box::pin(async { Ok(OperationOutput { status: 200, payload: Vec::new(), metadata: BTreeMap::new() }) })
        });
        let ctx = context();
        let out = router.invoke(&ctx, call("POST /orders/7")).await.expect("405 output");
        assert_eq!(out.status, 405, "wrong method returns 405");
        assert_eq!(out.metadata.get("allow").map(String::as_str), Some("GET, HEAD"), "canonical Allow header");
    }

    #[tokio::test]
    async fn unmatched_path_returns_404_without_running_a_handler() {
        let router = RestRouterInvoker::new().get("/orders", |_req| {
            Box::pin(async { panic!("handler must not run for unmatched paths") })
        });
        let ctx = context();
        let err = router.invoke(&ctx, call("GET /missing")).await.expect_err("404 error");
        assert_eq!(err.kind().http_status(), 404, "unmatched path maps to 404");
    }
}
