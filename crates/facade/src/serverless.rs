//! In-memory serverless adapter over the pipeline dispatch.
//!
//! One request value in, one response value out: no sockets, no
//! listener, no runtime ownership beyond the caller's executor. The
//! same mux, invoker, and pipeline factory a socket composition uses
//! serve the modelled request through the same dispatch path; caller
//! route policies (defaults unless configured via
//! [`ServerlessApp::with_policies`]) decide the serving policies.
//!
//! [`ServerlessApp::run_runtime_loop`] (module `serverless_runtime`)
//! additionally drives a generic serverless HTTP polling runtime
//! directly over plain blocking HTTP, with no external runtime SDK.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use orion_contracts::{CancellationToken, OperationInvoker};

use crate::http_dispatch::error_body;
use crate::http_server::HttpRequest;
use crate::mux::ProtocolMux;
use crate::pipeline::Pipeline;
use crate::route_policies::RoutePolicies;

/// One modelled inbound request for [`ServerlessApp::handle`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerlessRequest {
    /// HTTP method token (normalized to upper case on dispatch).
    pub method: String,
    /// Request target path.
    pub path: String,
    /// Header map; keys are lower-cased on dispatch.
    pub headers: BTreeMap<String, String>,
    /// Raw request body.
    pub body: Vec<u8>,
}

impl ServerlessRequest {
    /// Creates an empty-body request.
    #[must_use]
    pub fn new(method: impl Into<String>, path: impl Into<String>) -> Self {
        Self { method: method.into(), path: path.into(), headers: BTreeMap::new(), body: Vec::new() }
    }
}

/// One modelled outbound response from [`ServerlessApp::handle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerlessResponse {
    /// HTTP status code.
    pub status: u16,
    /// Response headers.
    pub headers: BTreeMap<String, String>,
    /// Response body bytes.
    pub body: Vec<u8>,
}

/// Socket-free composition root for serverless-style invocation.
pub struct ServerlessApp {
    mux: Arc<ProtocolMux>,
    invoker: Arc<dyn OperationInvoker>,
    factory: Arc<dyn Fn() -> Pipeline + Send + Sync>,
    policies: RoutePolicies,
}

impl ServerlessApp {
    /// Creates an adapter over the given mux, invoker, and pipeline factory.
    #[must_use]
    pub fn new(
        mux: ProtocolMux,
        invoker: Arc<dyn OperationInvoker>,
        factory: Arc<dyn Fn() -> Pipeline + Send + Sync>,
    ) -> Self {
        Self { mux: Arc::new(mux), invoker, factory, policies: RoutePolicies::default() }
    }

    /// Sets the route policies evaluated for modelled requests.
    #[must_use]
    pub fn with_policies(mut self, policies: RoutePolicies) -> Self {
        self.policies = policies;
        self
    }

    /// Dispatches one modelled request through the pipeline.
    ///
    /// # Panics
    ///
    /// Panics when the static loopback peer address fails to parse,
    /// which cannot happen for the constant.
    pub async fn handle(&self, request: ServerlessRequest) -> ServerlessResponse {
        let http_request = HttpRequest {
            method: request.method.to_ascii_uppercase(),
            path: request.path,
            headers: request
                .headers
                .into_iter()
                .map(|(name, value)| (name.to_ascii_lowercase(), value))
                .collect(),
            body: request.body,
            is_http2: false,
        };
        let accept_encoding = http_request.headers.get("accept-encoding").cloned();
        let policies = &self.policies;
        let cancellation = CancellationToken::new();
        let peer: SocketAddr = "127.0.0.1:0".parse().expect("loopback peer parses");
        let template = if policies.route_status_metrics {
            crate::server_span::route_template(&self.mux, &http_request.method, &http_request.path)
        } else {
            None
        };
        let path_has_template =
            template.is_some() || self.mux.has_route_template(&http_request.method, &http_request.path);
        let method_label = crate::server_span::static_method(&http_request.method);
        let outcome = crate::request_hooks::dispatch_with_hooks(
            &self.mux,
            self.invoker.as_ref(),
            self.factory.as_ref(),
            &http_request,
            peer,
            policies,
            &cancellation,
            None,
        )
        .await;
        // Mirror the socket path's route-status recording (templates
        // when opted in, unmatched samples otherwise) so configured
        // policies take effect without a listener.
        let status = match &outcome {
            Ok((status, _, _)) => *status,
            Err(error) => error.kind().http_status(),
        };
        if let Some(template) = template {
            crate::http_metrics::record_route_status(template, method_label, status);
        } else if status == 404 && !path_has_template {
            orion_contracts::record_unmatched();
        }
        match outcome {
            Ok((status, body, mut headers)) => {
                let body = crate::http_server::maybe_compress_response(
                    Some(&self.policies),
                    status,
                    accept_encoding.as_deref(),
                    &mut headers,
                    body,
                );
                ServerlessResponse { status, headers, body }
            }
            Err(error) => ServerlessResponse {
                status: error.kind().http_status(),
                headers: BTreeMap::from([(
                    String::from("content-type"),
                    String::from("application/problem+json"),
                )]),
                body: error_body(&error),
            },
        }
    }
}

impl core::fmt::Debug for ServerlessApp {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ServerlessApp").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use orion_contracts::{
        BoxFuture, CallContext, DomainError, OperationCall, OperationInvoker, OperationOutput,
    };

    use super::{ServerlessApp, ServerlessRequest};
    use crate::mux::{HttpProtocolAdapter, MatchPriority, ProtocolMux};
    use crate::pipeline::Pipeline;
    use crate::route_policies::RoutePolicies;

    #[derive(Debug)]
    struct Echo;

    impl OperationInvoker for Echo {
        fn invoke<'a>(
            &'a self,
            _ctx: &'a CallContext,
            call: OperationCall,
        ) -> BoxFuture<'a, Result<OperationOutput, DomainError>> {
            Box::pin(async move {
                Ok(OperationOutput { status: 200, payload: call.payload, metadata: BTreeMap::new() })
            })
        }
    }

    #[derive(Debug)]
    struct SrvMeta;

    impl HttpProtocolAdapter for SrvMeta {
        fn name(&self) -> &'static str {
            "srv-meta"
        }
        fn matches_http(&self, _method: &str, _path: &str, _upgrade: Option<&str>) -> MatchPriority {
            MatchPriority::NoMatch
        }
        fn routes_metadata(&self) -> &'static [(&'static str, &'static str)] {
            &[("GET", "/srv/{id}")]
        }
    }

    #[tokio::test]
    async fn configured_policies_reach_modelled_dispatch() {
        let mut mux = ProtocolMux::new();
        mux.register_http(Box::new(SrvMeta));
        let policies = RoutePolicies { route_status_metrics: true, ..RoutePolicies::default() };
        let app = ServerlessApp::new(mux, Arc::new(Echo), Arc::new(Pipeline::new))
            .with_policies(policies);
        let response = app
            .handle(ServerlessRequest::new("GET", "/srv/widget"))
            .await;
        assert_eq!(
            response.status, 200,
            "modelled dispatch succeeds, body: {}",
            String::from_utf8_lossy(&response.body)
        );
        let rendered = crate::http_metrics::render_route_status();
        assert!(
            rendered.contains("route=\"/srv/{id}\""),
            "caller policies were applied: {rendered}"
        );
    }
}
