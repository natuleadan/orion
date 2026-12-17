//! Deferred registration of extra HTTP protocol adapters and method-aware dispatch.

#[cfg(feature = "rest")]
use std::collections::{BTreeMap, BTreeSet};

#[cfg(feature = "rest")]
use orion_contracts::{DomainError, OperationInvoker};
#[cfg(feature = "rest")]
use orion_transport_rest::redirect::MethodAwarePipeline;
#[cfg(feature = "rest")]
use orion_transport_rest::router::RouteResolution;
#[cfg(feature = "rest")]
use orion_transport_rest::{
    CachePolicy, HttpMethod as RestHttpMethod, HttpRequest as RestHttpRequest, PipelinePolicy,
    RedirectPolicy, Router,
};

use crate::builder::AppBuilder;
use crate::mux::{HttpProtocolAdapter, ProtocolMux};

/// Registers deferred adapters on the final mux, after any injected mux.
pub(crate) fn register_extra(
    mux: &mut ProtocolMux,
    adapters: Vec<Box<dyn HttpProtocolAdapter>>,
) {
    for adapter in adapters {
        mux.register_http(adapter);
    }
}

impl AppBuilder {
    /// Adds an HTTP protocol adapter to the final composition.
    pub(crate) fn with_http_adapter(
        mut self,
        adapter: Box<dyn HttpProtocolAdapter>,
    ) -> Self {
        self.extra_http.push(adapter);
        self
    }
}

#[cfg(feature = "rest")]
pub(crate) type HttpReply = (u16, Vec<u8>, BTreeMap<String, String>);

/// Maps a wire method token onto the closed REST pipeline method set.
#[cfg(feature = "rest")]
fn rest_method(method: &str) -> Option<RestHttpMethod> {
    match method {
        "GET" => Some(RestHttpMethod::Get),
        "HEAD" => Some(RestHttpMethod::Head),
        "POST" => Some(RestHttpMethod::Post),
        "PUT" => Some(RestHttpMethod::Put),
        "PATCH" => Some(RestHttpMethod::Patch),
        "DELETE" => Some(RestHttpMethod::Delete),
        _ => None,
    }
}

/// Resolves method-awareness for adapter-declared routes before fallback dispatch.
///
/// `HEAD` falls back to the registered `GET` route with an empty body; a path
/// served only by other methods yields `405` with the canonical `Allow` value.
#[cfg(feature = "rest")]
pub(crate) fn method_aware_dispatch(
    mux: &ProtocolMux,
    request: &crate::http_server::HttpRequest,
    invoker: &dyn OperationInvoker,
) -> Result<Option<HttpReply>, DomainError> {
    let (path_only, query) = request.path.split_once('?').map_or((request.path.as_str(), ""), |(p, q)| (p, q));
    if mux.route_http(&request.method, &request.path, None).is_some() {
        return Ok(None);
    }
    let Some(rest_method) = rest_method(&request.method) else {
        return Ok(None);
    };
    let mut app = MethodAwarePipeline::new(
        PipelinePolicy::new().with_posture(RedirectPolicy::None, CachePolicy::Public),
    );
    let mut router = Router::<Vec<u8>>::new();
    let mut seen = BTreeSet::new();
    for (method, pattern) in mux.routes_metadata() {
        if !seen.insert((method, pattern)) {
            continue;
        }
        app.add_route(method, pattern, Vec::new());
        router.add_route(method, pattern, Vec::new());
    }
    match router.resolve(&request.method, path_only) {
        RouteResolution::HeadFallback => {
            let head_reply = mux
                .dispatch_http_with("GET", &request.path, &request.body, &request.headers, invoker)
                .or_else(|| {
                    (path_only != request.path.as_str())
                        .then(|| mux.dispatch_http_with("GET", path_only, &request.body, &request.headers, invoker))
                        .flatten()
                });
            if let Some(reply) = head_reply {
                let mut reply = reply?;
                let len = reply.body.len().to_string();
                let has_cl = reply
                    .headers
                    .keys()
                    .any(|key| key.eq_ignore_ascii_case("content-length"));
                if !has_cl {
                    reply.headers.insert(String::from("content-length"), len);
                }
                return Ok(Some((reply.status, Vec::new(), reply.headers)));
            }
        }
        RouteResolution::TrailingSlashRedirect { location } => {
            let extra = BTreeMap::from([(String::from("Location"), location), (String::from("Cache-Control"), String::from("no-store"))]);
            return Ok(Some((307, Vec::new(), extra)));
        }
        RouteResolution::MethodNotAllowed { allow } => {
            let headers: Vec<(String, String)> =
                request.headers.iter().map(|(n, v)| (n.clone(), v.clone())).collect();
            let rest = RestHttpRequest::new(rest_method, path_only, query, &headers, &request.body, 0);
            let response = app.handle(&rest);
            let mut extra = BTreeMap::new();
            for name in ["Allow", "Content-Type", "Cache-Control"] {
                if let Some(value) = response.header(name) {
                    extra.insert(String::from(name), String::from(value));
                }
            }
            if !extra.keys().any(|key| key.eq_ignore_ascii_case("allow")) {
                extra.insert(String::from("Allow"), allow);
            }
            return Ok(Some((response.status(), response.body().to_vec(), extra)));
        }
        _ => {}
    }
    Ok(None)
}
