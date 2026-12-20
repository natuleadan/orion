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

use orion_contracts::{CancellationToken, DomainError, OperationInvoker};

use crate::access_log::{capture_log_fields, elapsed_ms, record_http_outcome, unix_ms_u64};
use crate::admission::ConnectionAdmission;
use crate::http_dispatch::{correlation_headers, error_body_correlated, sanitize_inbound};
use crate::http_server::HttpRequest;
use crate::mux::ProtocolMux;
use crate::pipeline::Pipeline;
use crate::request_hooks::{emit_pre_dispatch_rejection, request_id_from};
use crate::route_policies::RoutePolicies;
use crate::server_span::ServerSpanCapture;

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
    hooks: Option<Arc<orion_runtime::HookRegistry>>,
    admission: Option<ConnectionAdmission>,
}

impl ServerlessApp {
    /// Creates an adapter over the given mux, invoker, and pipeline factory.
    #[must_use]
    pub fn new(
        mux: ProtocolMux,
        invoker: Arc<dyn OperationInvoker>,
        factory: Arc<dyn Fn() -> Pipeline + Send + Sync>,
    ) -> Self {
        Self {
            mux: Arc::new(mux),
            invoker,
            factory,
            policies: RoutePolicies::default(),
            hooks: None,
            admission: None,
        }
    }

    /// Sets the route policies evaluated for modelled requests.
    #[must_use]
    pub fn with_policies(mut self, policies: RoutePolicies) -> Self {
        self.policies = policies;
        self
    }

    /// Registers lifecycle hooks emitted around modelled serverless invocations.
    #[must_use]
    pub fn with_hooks(mut self, hooks: Arc<orion_runtime::HookRegistry>) -> Self {
        self.hooks = Some(hooks);
        self
    }

    /// Installs orthogonal request admission control for modelled invocations.
    #[must_use]
    pub fn with_admission(mut self, admission: ConnectionAdmission) -> Self {
        self.admission = Some(admission);
        self
    }

    /// Emits an access-log line for every modelled serverless invocation.
    #[cfg(feature = "resilience")]
    #[must_use]
    pub fn with_access_log(
        mut self,
        sink: Arc<dyn orion_contracts::LogSink>,
        mode: orion_contracts::AccessLogMode,
    ) -> Self {
        self.policies.access_log = Some(crate::access_log::AccessLogRuntime::new(sink, mode, 1_000));
        self
    }

    /// Exports one automatic server span per modelled serverless invocation.
    #[cfg(feature = "resilience")]
    #[must_use]
    pub fn with_span_exporter(
        mut self,
        exporter: Arc<dyn orion_contracts::observe::SpanExporter + Send + Sync>,
    ) -> Self {
        self.policies.span_exporter = Some(crate::server_span::SpanRuntime::all(exporter));
        self
    }

    /// Sets trusted proxy CIDRs evaluated for `X-Forwarded-For` sanitization.
    #[must_use]
    pub fn with_trusted_proxies(mut self, proxies: Vec<String>) -> Self {
        self.policies.trusted_cidrs = crate::proxy_trust::parse_trusted_cidrs(&proxies);
        self.policies.trusted_proxies = proxies;
        self
    }

    /// Sets phase timeouts stored on the modelled route policies.
    #[must_use]
    pub const fn with_timeouts(mut self, timeouts: crate::server_config::ServerTimeouts) -> Self {
        self.policies.timeouts = timeouts;
        self
    }

    /// Dispatches one modelled request through the pipeline.
    ///
    /// # Panics
    ///
    /// Panics when the static loopback peer address fails to parse,
    /// which cannot happen for the constant.
    pub async fn handle(&self, request: ServerlessRequest) -> ServerlessResponse {
        let started = std::time::Instant::now();
        let ts_ms = unix_ms_u64();
        let mut http_request = HttpRequest {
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
        let request_id = request_id_from(&http_request);
        let mut log_capture = policies.access_log.as_ref().map(|_| capture_log_fields(&http_request));
        if let Some(captured) = &mut log_capture { request_id.clone_into(&mut captured.request_id); }
        let span_capture = policies
            .span_exporter
            .as_ref()
            .map(|runtime| ServerSpanCapture::capture(&http_request, &self.mux, runtime.clone()));
        if let (Some(captured), Some(span)) = (&mut log_capture, &span_capture) {
            captured.span_id = crate::access_log::hex_bytes(&span.context().span_id);
            if captured.trace_id.is_empty() {
                captured.trace_id = crate::access_log::hex_bytes(&span.context().trace_id);
            }
        }
        let template = if policies.metrics_opt_ins.status {
            crate::server_span::route_template(&self.mux, &http_request.method, &http_request.path)
        } else {
            None
        };
        let path_has_template =
            template.is_some() || self.mux.has_route_template(&http_request.method, &http_request.path);
        let method_label = crate::server_span::static_method(&http_request.method);
        let _req_guard = match self.admission.as_ref().map(ConnectionAdmission::start_request) {
            Some(Ok(guard)) => Some(guard),
            Some(Err(err)) => {
                return self.reject_early(
                    &err,
                    &request_id,
                    ts_ms,
                    started,
                    log_capture.as_ref(),
                    span_capture.as_ref(),
                );
            }
            None => None,
        };
        if let Err(err) = sanitize_inbound(&mut http_request, peer, policies) {
            return self.reject_early(
                &err,
                &request_id,
                ts_ms,
                started,
                log_capture.as_ref(),
                span_capture.as_ref(),
            );
        }
        let outcome = crate::request_hooks::dispatch_with_hooks_tracked(
            &self.mux, self.invoker.as_ref(), self.factory.as_ref(), &mut http_request, peer, policies, &cancellation,
            self.hooks.clone(), None, self.hooks.as_ref().map(|_| Arc::new(std::sync::atomic::AtomicBool::new(false))), None, &request_id,
        ).await;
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
        let (response, response_bytes, error_code) =
            self.finish_response(outcome, accept_encoding.as_deref(), &request_id, ts_ms);
        if let Some(runtime) = &policies.access_log {
            runtime.emit_captured(
                log_capture.as_ref(),
                status,
                elapsed_ms(started),
                response_bytes,
                error_code.as_deref(),
            );
        }
        if let Some(span) = &span_capture {
            span.finish(status);
        }
        response
    }

    fn finish_response(
        &self,
        outcome: crate::http_dispatch::DispatchResult,
        accept_encoding: Option<&str>,
        request_id: &str,
        ts_ms: u64,
    ) -> (ServerlessResponse, u64, Option<String>) {
        match outcome {
            Ok((status, body, mut headers)) => {
                for (name, value) in correlation_headers(request_id, ts_ms) {
                    headers.entry(name).or_insert(value);
                }
                let body = crate::http_server::maybe_compress_response(
                    Some(&self.policies),
                    status,
                    accept_encoding,
                    &mut headers,
                    body,
                );
                let bytes = u64::try_from(body.len()).unwrap_or(u64::MAX);
                (ServerlessResponse { status, headers, body }, bytes, None)
            }
            Err(error) => {
                let code = Some(error.code().to_owned());
                let body = error_body_correlated(&error, request_id, ts_ms);
                let bytes = u64::try_from(body.len()).unwrap_or(u64::MAX);
                let mut headers = correlation_headers(request_id, ts_ms);
                headers.insert(String::from("content-type"), String::from("application/problem+json"));
                (
                    ServerlessResponse {
                        status: error.kind().http_status(),
                        headers,
                        body,
                    },
                    bytes,
                    code,
                )
            }
        }
    }

    fn reject_early(
        &self,
        error: &DomainError,
        request_id: &str,
        ts_ms: u64,
        started: std::time::Instant,
        log_capture: Option<&crate::access_log::LogCapture>,
        span_capture: Option<&ServerSpanCapture>,
    ) -> ServerlessResponse {
        let status = error.kind().http_status();
        record_http_outcome(status, started);
        emit_pre_dispatch_rejection(self.hooks.as_ref(), Some(request_id), status, error);
        let body = error_body_correlated(error, request_id, ts_ms);
        if let Some(runtime) = &self.policies.access_log {
            runtime.emit_captured(
                log_capture,
                status,
                elapsed_ms(started),
                u64::try_from(body.len()).unwrap_or(u64::MAX),
                Some(error.code()),
            );
        }
        if let Some(span) = span_capture {
            span.finish(status);
        }
        let mut headers = correlation_headers(request_id, ts_ms);
        headers.insert(String::from("content-type"), String::from("application/problem+json"));
        ServerlessResponse { status, headers, body }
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
        let policies = RoutePolicies { metrics_opt_ins: crate::route_policies::MetricsOptIns { status: true, ..Default::default() }, ..RoutePolicies::default() };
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
