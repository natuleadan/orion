//! Code-first REST router implementing [`OperationInvoker`] over [`orion_transport_rest::Router`].

use std::collections::BTreeMap; use std::sync::Arc;

use orion_contracts::{BoxFuture, CallContext, DomainError, ErrorKind, OperationCall, OperationInvoker, OperationOutput};
use orion_transport_rest::Router;
use orion_transport_rest::router::RouteResolution;
use crate::extractors::CallExtractor;

/// Handler input carrying matched `:param` captures, query parameters, and headers.
#[non_exhaustive]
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
    /// Named route patterns visible to this router, for URL generation.
    pub route_names: std::sync::Arc<BTreeMap<String, String>>,
    /// Application state bag attached by the router, when configured.
    pub app_state: Option<std::sync::Arc<crate::state::AppState>>,
    /// Pattern of the route that matched this request, when known.
    pub matched_pattern: Option<String>,
    /// Declared name of the matched route, when it was registered
    /// with one.
    pub matched_name: Option<String>,
    /// Named custom binders registered on the router.
    pub binders: std::sync::Arc<BTreeMap<String, crate::binder::NamedSourceFn>>,
    /// Optional validator applied to bound value maps.
    pub bind_validator: Option<crate::binder::ValueMapValidatorFn>,
    /// Parameters captured by a domain host pattern, when matched.
    pub host_route_params: BTreeMap<String, String>,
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

    /// Returns a captured path parameter, or `default` when absent.
    #[must_use]
    pub fn param_or<'s>(&'s self, name: &str, default: &'s str) -> &'s str {
        self.param(name).unwrap_or(default)
    }

    /// Returns a query parameter, or `default` when absent.
    #[must_use]
    pub fn query_or<'s>(&'s self, name: &str, default: &'s str) -> &'s str {
        self.query_param(name).unwrap_or(default)
    }

    /// Returns an inbound header, or `default` when absent.
    #[must_use]
    pub fn header_or<'s>(&'s self, name: &str, default: &'s str) -> &'s str {
        self.header(name).unwrap_or(default)
    }

    /// Returns the value of cookie `name` from the `Cookie` header.
    ///
    /// Names match case-sensitively; a bare cookie name yields `""`.
    #[must_use]
    pub fn cookie(&self, name: &str) -> Option<&str> {
        orion_transport_rest::extract::cookie_pair_value(self.header("cookie")?, name)
    }

    /// Strips `Content-Type` parameters, returning the bare media type.
    ///
    /// A present-but-empty value yields `Some("")`.
    #[must_use]
    pub fn content_type(&self) -> Option<&str> {
        self.header("content-type")
            .map(|value| value.split(';').next().unwrap_or(value).trim())
    }

    /// Whether the request declares a JSON media type.
    ///
    /// True for `application/json` and structured `+json` suffix types
    /// (case-insensitive); `text/json` is deliberately not JSON here.
    #[must_use]
    pub fn is_json(&self) -> bool {
        let Some(media_type) = self.content_type() else {
            return false;
        };
        if media_type.eq_ignore_ascii_case("application/json") {
            return true;
        }
        let bytes = media_type.as_bytes();
        bytes.len() >= 6
            && bytes[bytes.len() - 5..].eq_ignore_ascii_case(b"+json")
            && media_type[..media_type.len() - 5].contains('/')
    }

    /// Returns the per-request CSP nonce when the route opted into nonce rendering.
    #[cfg(feature = "resilience")]
    #[must_use]
    pub fn csp_nonce(&self) -> Option<std::sync::Arc<str>> {
        self.ctx
            .extension::<crate::pipeline::csp_nonce::CspNonce>()
            .map(|nonce| std::sync::Arc::clone(&nonce.0))
    }

    /// Runs a [`CallExtractor`] extractor over this request's context, call, and headers.
    ///
    /// # Errors
    ///
    /// Propagates any [`DomainError`] returned by `T::extract_from_call`.
    pub fn extract<T: CallExtractor>(&self) -> Result<T, DomainError> {
        T::extract_from_call(self.ctx, self.call, &self.headers)
    }
}

type BoxRestHandler = Arc<dyn for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>> + Send + Sync>;


/// Code-first REST router bridging HTTP dispatch, path parameters, and [`CallExtractor`].
#[derive(Clone)]
pub struct RestRouterInvoker {
    router: Router<BoxRestHandler>,
    declared: Vec<(String, String)>, declared_names: Vec<Option<String>>, mount_prefixes: Vec<(String, String)>, trailing_slash_redirects: Vec<(String, String)>,
    names: Arc<BTreeMap<String, String>>,
    app_state: Option<Arc<crate::state::AppState>>,
    binders: Arc<BTreeMap<String, crate::binder::NamedSourceFn>>,
    bind_validator: Option<crate::binder::ValueMapValidatorFn>,
    hooks: Option<Arc<orion_runtime::HookRegistry>>,
    domain_routes: Vec<(String, RestRouterInvoker)>, pub(crate) expose_head: crate::rest_router_head::ExposeHeadRoutes,
}

impl Default for RestRouterInvoker {
    fn default() -> Self {
        Self {
            router: Router::new(),
            declared: Vec::new(), declared_names: Vec::new(), mount_prefixes: Vec::new(), trailing_slash_redirects: Vec::new(),
            names: Arc::new(BTreeMap::new()),
            app_state: None,
            binders: Arc::new(BTreeMap::new()),
            bind_validator: None,
            hooks: None,
            domain_routes: Vec::new(), expose_head: crate::rest_router_head::ExposeHeadRoutes::Enabled,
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
    where F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>> + Send + Sync + 'static {
        let upper = method.to_ascii_uppercase();
        self.declared.push((upper.clone(), String::from(pattern)));
        self.declared_names.push(None);
        self.router.add_route(&upper, pattern, Arc::new(handler));
        self.emit_route_registered(&upper, pattern);
        self
    }

    /// Registers a handler with an explicit per-route [`RoutePolicy`](crate::route_policies::RoutePolicy).
    #[must_use]
    pub fn route_with_policy<F>(mut self, method: &str, pattern: &str, policy: &crate::route_policies::RoutePolicy, handler: F) -> Self
    where F: for<'r> Fn(RestRequest<'r>) -> BoxFuture<'r, Result<OperationOutput, DomainError>> + Send + Sync + 'static {
        let upper = method.to_ascii_uppercase();
        self.declared.push((upper.clone(), String::from(pattern)));
        self.declared_names.push(None);
        if policy.trailing_slash_redirect {
            self.trailing_slash_redirects.push((upper.clone(), String::from(pattern)));
        }
        let mut transport_policy = orion_transport_rest::router::RoutePolicy::new();
        if policy.trailing_slash_redirect { transport_policy = transport_policy.with_trailing_slash_redirect(); }
        self.router.add_route_with_policy(&upper, pattern, Arc::new(handler), transport_policy);
        self.emit_route_registered(&upper, pattern);
        self
    }

    /// Registers a `GET` handler for `pattern`.
    #[must_use]
    pub fn routes(&self) -> &[(String, String)] {
        &self.declared
    }

    /// Returns the opt-in trailing-slash routes declared via [`Self::route_with_policy`].
    #[must_use]
    pub fn trailing_slash_routes(&self) -> &[(String, String)] {
        &self.trailing_slash_redirects
    }
}

#[path = "rest_router/verbs.rs"]
mod verbs;
#[path = "rest_router_registration.rs"]
mod ext;
pub use ext::MountOptions;
#[path = "rest_router_chain.rs"]
mod chain_impl;
pub use chain_impl::PathRegistrar;

#[path = "rest_request_accessors_ext.rs"]
mod request_ext;
#[path = "rest_request_accessors.rs"]
mod accessors_impl;
pub use ext::{PageView, RestGroup}; pub use request_ext::HostParts;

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
    fn trailing_slash_target(&self, method: &str, target: &str) -> Option<String> {
        self.router.trailing_slash_target(method, target)
    }

    fn route_matches(&self, method: &str, target: &str) -> bool {
        let path = target.split('?').next().unwrap_or(target);
        self.router.route_matches(method, path)
            || self.domain_routes.iter().any(|(_pattern, sub)| sub.router.route_matches(method, path))
    }

    fn invoke<'a>(
        &'a self,
        ctx: &'a CallContext,
        call: OperationCall,
    ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
        Box::pin(async move {
            if !self.domain_routes.is_empty() {
                let host = call.metadata.iter().find(|(name, _)| name.eq_ignore_ascii_case("host") || name.strip_prefix("http.header.").is_some_and(|h| h.eq_ignore_ascii_case("host"))).map(|(_n, v)| v.clone()).unwrap_or_default(); let (method, path, _query) = split_operation(&call.operation);
                for (pattern, sub) in &self.domain_routes {
                    if let Some(params) = chain_impl::match_host_pattern(pattern, &host) && sub.router.route_matches(method, path) {
                        return sub.invoke_dispatch(ctx, call, params).await;
                    }
                }
            }
            self.invoke_dispatch(ctx, call, BTreeMap::new()).await
        })
    }
}

impl RestRouterInvoker {
    #[expect(clippy::too_many_lines, reason = "dispatch mirrors the previous invoke body with domain params threaded")]
    pub(super) async fn invoke_dispatch(
        &self,
        ctx: &CallContext,
        call: OperationCall,
        host_route_params: BTreeMap<String, String>,
    ) -> Result<OperationOutput, DomainError> {
            let (method, path, raw_query) = split_operation(&call.operation);
            let target = if raw_query.is_empty() { String::from(path) } else { format!("{path}?{raw_query}") };
            if let RouteResolution::TrailingSlashRedirect { location } = self.router.resolve(method, &target) {
                return Ok(OperationOutput {
                    status: 307,
                    payload: Vec::new(),
                    metadata: BTreeMap::from([
                        (String::from("Location"), location),
                        (String::from("Cache-Control"), String::from("no-store")),
                    ]),
                });
            }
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
                    matched_pattern: Some(matched.pattern.to_string()),
                    matched_name: matched.name.map(str::to_string),
                    query,
                    headers,
                    body: &call.payload,
                    route_names: Arc::clone(&self.names),
                    app_state: self.app_state.clone(),
                    binders: Arc::clone(&self.binders),
                    bind_validator: self.bind_validator.clone(),
                    host_route_params: host_route_params.clone(),
                };
                return (matched.handler)(req).await;
            }
            match self.router.resolve(method, path) {
                RouteResolution::HeadFallback => {
                    if self.expose_head == crate::rest_router_head::ExposeHeadRoutes::Disabled {
                        return Ok(OperationOutput { status: 405, payload: Vec::new(), metadata: BTreeMap::from([(String::from("allow"), String::from("GET"))]) });
                    }
                    if let Some(matched) = self.router.match_route("GET", path) {
                        let (headers, query) = extract_headers_and_query(&call.metadata, raw_query);
                        let req = RestRequest {
                            ctx,
                            call: &call,
                            params: matched.params,
                            matched_pattern: Some(matched.pattern.to_string()),
                            matched_name: matched.name.map(str::to_string),
                            query,
                            headers,
                            body: &call.payload,
                        route_names: Arc::clone(&self.names),
                        app_state: self.app_state.clone(),
                        binders: Arc::clone(&self.binders),
                        bind_validator: self.bind_validator.clone(),
                        host_route_params: host_route_params.clone(),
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
                RouteResolution::TrailingSlashRedirect { location } => Ok(OperationOutput {
                    status: 307,
                    payload: Vec::new(),
                    metadata: BTreeMap::from([
                        (String::from("Location"), location),
                        (String::from("Cache-Control"), String::from("no-store")),
                    ]),
                }),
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
    async fn trailing_slash_opt_in_redirects_307_without_running_the_handler() {
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = std::sync::Arc::clone(&calls);
        let router = RestRouterInvoker::new().route_with_policy(
            "GET",
            "/orders",
            &crate::route_policies::RoutePolicy::new().with_trailing_slash_redirect(),
            move |_req| {
                let seen = std::sync::Arc::clone(&seen);
                Box::pin(async move {
                    seen.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                    Ok(OperationOutput { status: 200, payload: Vec::new(), metadata: BTreeMap::new() })
                })
            },
        );
        let ctx = context();
        let out = router.invoke(&ctx, call("GET /orders/?page=2")).await.expect("307 output");
        assert_eq!(out.status, 307, "opt-in trailing slash redirects");
        assert_eq!(out.metadata.get("Location").map(String::as_str), Some("/orders?page=2"), "safe query preserved");
        assert_eq!(calls.load(std::sync::atomic::Ordering::Acquire), 0, "handler must not run for a redirect");
        let plain = router.invoke(&ctx, call("GET /orders")).await.expect("canonical form runs the handler");
        assert_eq!(plain.status, 200, "canonical form does not redirect");
        assert_eq!(calls.load(std::sync::atomic::Ordering::Acquire), 1, "canonical handler ran once");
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
