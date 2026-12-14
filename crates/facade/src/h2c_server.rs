//! Prior-knowledge HTTP/2 (h2c) serving on the TCP listener.
//!
//! The accept loop peeks each connection: a client-preface match
//! hands the stream to a hyper HTTP/2 connection service that
//! converts every request into the same `HttpRequest` shape the
//! socket path dispatches, so gRPC unary calls and plain HTTP/2
//! requests share the mux, policies, hooks and pipeline. Anything
//! else keeps the HTTP/1.1 path untouched.

use std::collections::{BTreeMap, VecDeque};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use http_body::{Body, Frame};
use hyper::body::{Bytes, Incoming};
use hyper::header::{HeaderName, HeaderValue};
use hyper::service::Service;
use tokio::net::TcpStream;

use orion_contracts::{BoxFuture, CancellationToken, DomainError, OperationInvoker};

use crate::admission::ConnectionAdmission;
use crate::http_dispatch::{correlation_headers, error_body_correlated};
use crate::http_server::HttpRequest;
use crate::http_targets::ConnectionTargets;
use crate::http_version::TransportSecurity;
use crate::mux::ProtocolMux;
use crate::pipeline::Pipeline;
use crate::route_policies::RoutePolicies;
use orion_runtime::HookRegistry;

const HTTP2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Returns `true` when the stream begins with the HTTP/2 client preface.
///
/// Peeking never consumes bytes: the HTTP/1.1 path reads the same
/// stream afterwards when the preface does not match. The wait is
/// bounded so idle connections fall through to the HTTP/1.1 path.
pub(crate) async fn is_http2_preface(stream: &TcpStream) -> bool {
    let mut buf = [0u8; 24];
    let deadline = tokio::time::Instant::now() + Duration::from_millis(250);
    loop {
        match tokio::time::timeout_at(deadline, stream.peek(&mut buf)).await {
            Ok(Ok(filled)) => {
                if filled >= HTTP2_PREFACE.len() {
                    return buf[..HTTP2_PREFACE.len()] == *HTTP2_PREFACE;
                }
                if filled == 0 || !HTTP2_PREFACE.starts_with(&buf[..filled]) {
                    return false;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            _ => return false,
        }
    }
}

/// Owned response body for hyper (single in-memory chunk).
pub(crate) struct OwnedBody {
    chunks: VecDeque<Bytes>,
}

impl OwnedBody {
    fn new(body: Vec<u8>) -> Self {
        let chunks = if body.is_empty() {
            VecDeque::new()
        } else {
            VecDeque::from([Bytes::from(body)])
        };
        Self { chunks }
    }
}

impl Body for OwnedBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Poll::Ready(self.chunks.pop_front().map(|chunk| Ok(Frame::data(chunk))))
    }
}

async fn collect_body_capped(body: Incoming, max_bytes: usize, read_body_ms: u64) -> Result<Vec<u8>, DomainError> {
    let mut pinned = Box::pin(body);
    let mut out = Vec::new();
    let collecting = std::future::poll_fn(|cx| loop {
        match pinned.as_mut().poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Ok(data) = frame.into_data() {
                    out.extend_from_slice(&data);
                    if out.len() > max_bytes {
                        return Poll::Ready(Err(DomainError::new(
                            orion_contracts::ErrorKind::PayloadTooLarge,
                            "H2C_BODY_TOO_LARGE",
                            "request body too large",
                        )));
                    }
                }
            }
            Poll::Ready(_) => return Poll::Ready(Ok(())),
            Poll::Pending => return Poll::Pending,
        }
    });
    match tokio::time::timeout(Duration::from_millis(read_body_ms.max(1)), collecting).await {
        Ok(Ok(())) => Ok(out),
        Ok(Err(error)) => Err(error),
        Err(_) => Err(DomainError::new(
            orion_contracts::ErrorKind::RequestTimeout,
            "H2C_BODY_TIMEOUT",
            "request body reading timed out",
        )),
    }
}

fn apply_h2c_security_headers(
    mut builder: hyper::http::response::Builder,
    existing: &BTreeMap<String, String>,
    security: TransportSecurity,
) -> hyper::http::response::Builder {
    let defaults = orion_security::SecurityHeadersPolicy {
        hsts_max_age_secs: matches!(security, TransportSecurity::Tls).then_some(31_536_000),
        ..orion_security::SecurityHeadersPolicy::default()
    };
    for (sec_name, sec_value) in defaults.render_headers() {
        if existing.keys().any(|name| name.eq_ignore_ascii_case(&sec_name)) {
            continue;
        }
        if let (Ok(name), Ok(value)) = (HeaderName::from_bytes(sec_name.to_ascii_lowercase().as_bytes()), HeaderValue::from_str(&orion_security::HeaderSanitize::sanitize_component(&sec_value))) {
            builder = builder.header(name, value);
        }
    }
    builder
}

fn problem_response(
    status: u16,
    error: &DomainError,
    request_id: &str,
    ts_ms: u64,
    security: TransportSecurity,
) -> hyper::Response<OwnedBody> {
    let status = hyper::StatusCode::from_u16(status).unwrap_or(hyper::StatusCode::INTERNAL_SERVER_ERROR);
    let empty = BTreeMap::new();
    let mut builder = apply_h2c_security_headers(
        hyper::Response::builder()
            .status(status)
            .header(hyper::header::CONTENT_TYPE, "application/problem+json"),
        &empty,
        security,
    );
    for (k, v) in correlation_headers(request_id, ts_ms) {
        if let (Ok(name), Ok(val)) = (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(&v)) {
            builder = builder.header(name, val);
        }
    }
    builder
        .body(OwnedBody::new(error_body_correlated(error, request_id, ts_ms)))
        .expect("static response parts are valid")
}

/// HTTP/2 service over the same dispatch the socket path uses.
#[derive(Clone)]
pub(crate) struct H2Service {
    peer: SocketAddr,
    mux: Arc<ProtocolMux>,
    invoker: Arc<dyn OperationInvoker>,
    factory: Arc<dyn Fn() -> Pipeline + Send + Sync>,
    admission: Option<ConnectionAdmission>,
    policies: RoutePolicies,
    cancellation: CancellationToken,
    hooks: Option<Arc<HookRegistry>>,
    transport_security: TransportSecurity,
}

impl H2Service {
    pub(crate) fn new(peer: SocketAddr, targets: ConnectionTargets) -> Self {
        Self {
            peer,
            mux: targets.mux,
            invoker: targets.invoker,
            factory: targets.factory,
            admission: targets.admission,
            policies: targets.policies,
            cancellation: targets.cancellation,
            hooks: targets.hooks,
            transport_security: targets.transport_security,
        }
    }
}

impl Service<hyper::Request<Incoming>> for H2Service {
    type Response = hyper::Response<OwnedBody>;
    type Error = Infallible;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn call(&self, request: hyper::Request<Incoming>) -> Self::Future {
        let service = self.clone();
        Box::pin(async move { Ok(service.handle(request).await) })
    }
}


/// Folds hyper headers into the lowercase map the dispatch path consumes.
fn hyper_headers_to_map(headers: &hyper::HeaderMap) -> BTreeMap<String, String> {
    let mut folded: BTreeMap<String, String> = BTreeMap::new();
    for (name, value) in headers {
        let text = String::from_utf8_lossy(value.as_bytes());
        match folded.get_mut(name.as_str()) {
            Some(existing) => {
                if name.as_str().eq_ignore_ascii_case("cookie") {
                    existing.push_str("; ");
                } else {
                    existing.push(',');
                }
                existing.push_str(&text);
            }
            None => {
                folded.insert(name.as_str().to_owned(), text.into_owned());
            }
        }
    }
    folded
}

/// Per-request observability captures taken before dispatch.
struct ObservabilityCapture {
    log: Option<crate::access_log::LogCapture>,
    span: Option<crate::server_span::ServerSpanCapture>,
    template: Option<&'static str>,
    has_template: bool,
    method: &'static str,
}

impl H2Service {
    fn begin_observability(&self, request: &HttpRequest) -> ObservabilityCapture {
        let mut log = self
            .policies
            .access_log
            .as_ref()
            .map(|_| crate::access_log::capture_log_fields(request));
        let span = self.policies.span_exporter.as_ref().map(|runtime| {
            crate::server_span::ServerSpanCapture::capture(request, &self.mux, runtime.clone())
        });
        if let (Some(captured), Some(span)) = (&mut log, &span) {
            captured.span_id = crate::access_log::hex_bytes(&span.context().span_id);
            if captured.trace_id.is_empty() {
                captured.trace_id = crate::access_log::hex_bytes(&span.context().trace_id);
            }
        }
        let template = if self.policies.route_status_metrics {
            crate::server_span::route_template(&self.mux, &request.method, &request.path)
        } else {
            None
        };
        ObservabilityCapture {
            log,
            span,
            template,
            has_template: template.is_some() || self.mux.has_route_template(&request.method, &request.path),
            method: crate::server_span::static_method(&request.method),
        }
    }

    fn finish_observability(
        &self,
        capture: &ObservabilityCapture,
        started: std::time::Instant,
        status: u16,
        response_bytes: u64,
        error_code: Option<&str>,
    ) {
        if let Some(runtime) = &self.policies.access_log {
            runtime.emit_captured(
                capture.log.as_ref(),
                status,
                crate::access_log::elapsed_ms(started),
                response_bytes,
                error_code,
            );
        }
        if let Some(span) = &capture.span {
            span.finish(status);
        }
        if let Some(template) = capture.template {
            crate::http_metrics::record_route_status(template, capture.method, status);
        } else if status == 404 && !capture.has_template {
            orion_contracts::record_unmatched();
        }
    }

    fn emit_pre_dispatch_access_log(
        &self,
        request: Option<&HttpRequest>,
        status: u16,
        started: std::time::Instant,
        response_bytes: usize,
        error_code: &str,
    ) {
        if let Some(runtime) = &self.policies.access_log {
            let captured = request.map(crate::access_log::capture_log_fields);
            runtime.emit_captured(
                captured.as_ref(),
                status,
                crate::access_log::elapsed_ms(started),
                u64::try_from(response_bytes).unwrap_or(u64::MAX),
                Some(error_code),
            );
        }
    }

    async fn handle(&self, request: hyper::Request<Incoming>) -> hyper::Response<OwnedBody> {
        let started = std::time::Instant::now();
        let ts_ms = crate::access_log::unix_ms_u64();
        let _in_flight = crate::http_metrics::InFlightGuard::new();
        let _request_guard = match self.admission.as_ref().map(ConnectionAdmission::start_request) {
            Some(Ok(guard)) => Some(guard),
            Some(Err(error)) => {
                let status = error.kind().http_status();
                let req_id = format!("req-{ts_ms:016x}");
                crate::access_log::record_http_outcome(status, started);
                crate::request_hooks::emit_pre_dispatch_rejection(self.hooks.as_ref(), Some(&req_id), status, &error);
                let resp_len = error_body_correlated(&error, &req_id, ts_ms).len();
                self.emit_pre_dispatch_access_log(None, status, started, resp_len, error.code());
                return problem_response(status, &error, &req_id, ts_ms, self.transport_security);
            }
            None => None,
        };
        let (parts, body) = request.into_parts();
        let headers = hyper_headers_to_map(&parts.headers);
        let accept_encoding = headers.get("accept-encoding").cloned();
        let path = parts
            .uri
            .path_and_query()
            .map_or("/", |p| p.as_str())
            .to_owned();
        let req_id_probe = HttpRequest { method: parts.method.as_str().to_owned(), path: path.clone(), headers: headers.clone(), body: Vec::new(), is_http2: true };
        let req_id = crate::request_hooks::request_id_from(&req_id_probe);
        let max_bytes = (self.factory)().effective_max_body_bytes(&path);
        let body = match collect_body_capped(body, max_bytes, self.policies.timeouts.read_body_ms).await {
            Ok(body) => body,
            Err(error) => {
                let status = error.kind().http_status();
                crate::access_log::record_http_outcome(status, started);
                crate::request_hooks::emit_pre_dispatch_rejection(self.hooks.as_ref(), Some(&req_id), status, &error);
                let resp_len = error_body_correlated(&error, &req_id, ts_ms).len();
                self.emit_pre_dispatch_access_log(Some(&req_id_probe), status, started, resp_len, error.code());
                return problem_response(status, &error, &req_id, ts_ms, self.transport_security);
            }
        };
        let mut http_request = HttpRequest {
            method: parts.method.as_str().to_owned(),
            path,
            headers,
            body,
            is_http2: true,
        };
        let req_id = crate::request_hooks::request_id_from(&http_request);
        if let Err(error) = crate::http_dispatch::sanitize_inbound(&mut http_request, self.peer, &self.policies) {
            let status = error.kind().http_status();
            crate::access_log::record_http_outcome(status, started);
            crate::request_hooks::emit_pre_dispatch_rejection(self.hooks.as_ref(), Some(&req_id), status, &error);
            let resp_len = error_body_correlated(&error, &req_id, ts_ms).len();
            self.emit_pre_dispatch_access_log(Some(&http_request), status, started, resp_len, error.code());
            return problem_response(status, &error, &req_id, ts_ms, self.transport_security);
        }
        let observability = self.begin_observability(&http_request);
        let req_budget = Duration::from_millis(self.policies.timeouts.request_ms.max(1));
        let destroy_emitted = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let outcome = if let Ok(res) = tokio::time::timeout(
            req_budget,
            crate::request_hooks::dispatch_with_hooks_tracked(
                &self.mux,
                self.invoker.as_ref(),
                self.factory.as_ref(),
                &http_request,
                self.peer,
                &self.policies,
                &self.cancellation,
                self.hooks.clone(),
                None,
                Arc::clone(&destroy_emitted),
                None,
            ),
        )
        .await
        {
            res
        } else {
            crate::access_log::record_http_outcome(504, started);
            crate::request_hooks::emit_panicked_dispatch_once(
                self.hooks.as_ref(),
                &req_id,
                504,
                "H2C_REQUEST_TIMEOUT",
                &destroy_emitted,
            );
            Err(DomainError::new(orion_contracts::ErrorKind::Timeout, "H2C_REQUEST_TIMEOUT", "request timed out"))
        };
        let (response, status, response_bytes, error_code) =
            self.finish_h2c_response(outcome, accept_encoding.as_deref(), &req_id, ts_ms);
        self.finish_observability(&observability, started, status, response_bytes, error_code.as_deref());
        response
    }

    fn finish_h2c_response(
        &self,
        outcome: crate::http_dispatch::DispatchResult,
        accept_encoding: Option<&str>,
        req_id: &str,
        ts_ms: u64,
    ) -> (hyper::Response<OwnedBody>, u16, u64, Option<String>) {
        match outcome {
            Ok((status, body, mut response_headers)) => {
                for (k, v) in correlation_headers(req_id, ts_ms) {
                    response_headers.entry(k).or_insert(v);
                }
                let forbids_body = crate::http_io::status_forbids_body(status);
                let body = if forbids_body {
                    Vec::new()
                } else {
                    crate::http_server::maybe_compress_response(
                        Some(&self.policies),
                        status,
                        accept_encoding,
                        &mut response_headers,
                        body,
                    )
                };
                let bytes = u64::try_from(body.len()).unwrap_or(u64::MAX);
                let status_code = hyper::StatusCode::from_u16(status)
                    .unwrap_or(hyper::StatusCode::INTERNAL_SERVER_ERROR);
                let mut builder = apply_h2c_security_headers(
                    hyper::Response::builder().status(status_code),
                    &response_headers,
                    self.transport_security,
                );
                for (name, value) in &response_headers {
                    if forbids_body
                        && (name.eq_ignore_ascii_case("content-type")
                            || name.eq_ignore_ascii_case("content-length")
                            || name.eq_ignore_ascii_case("transfer-encoding"))
                    {
                        continue;
                    }
                    if name.eq_ignore_ascii_case("content-length")
                        && (!body.is_empty() || value.trim().parse::<usize>().is_err())
                    {
                        continue;
                    }
                    if name.eq_ignore_ascii_case("set-cookie") {
                        for cookie in value.split('\n').filter(|part| !part.is_empty()) {
                            if let Ok(hval) = HeaderValue::from_str(cookie) {
                                builder = builder.header(HeaderName::from_static("set-cookie"), hval);
                            }
                        }
                        continue;
                    }
                    if let (Ok(name), Ok(value)) =
                        (HeaderName::from_bytes(name.as_bytes()), HeaderValue::from_str(value))
                    {
                        builder = builder.header(name, value);
                    }
                }
                (
                    builder.body(OwnedBody::new(body)).expect("static response parts are valid"),
                    status,
                    bytes,
                    None,
                )
            }
            Err(error) => {
                let status = error.kind().http_status();
                let resp_body = error_body_correlated(&error, req_id, ts_ms);
                let bytes = u64::try_from(resp_body.len()).unwrap_or(u64::MAX);
                (problem_response(status, &error, req_id, ts_ms, self.transport_security), status, bytes, Some(error.code().to_owned()))
            }
        }
    }
}
