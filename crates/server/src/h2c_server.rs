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
use orion_mux::mux::ProtocolMux;
use crate::pipeline::Pipeline;
use crate::route_policies::RoutePolicies;
#[path = "h2c_finish.rs"]
mod finish_impl;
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

/// Consecutive empty DATA frames tolerated before the sequence is cut as a protocol error.
const MAX_CONSECUTIVE_EMPTY_DATA: usize = 10;

fn empty_data_flooded(run: usize) -> bool { run > MAX_CONSECUTIVE_EMPTY_DATA }
/// Consecutive-empty-DATA tracker: any non-empty frame resets the run.
struct EmptyDataRun(usize);

impl EmptyDataRun {
    fn new() -> Self { Self(0) }
    /// Notes one frame; returns `true` when the run exceeds the cap.
    fn note(&mut self, frame_len: usize) -> bool {
        if frame_len == 0 { self.0 += 1; empty_data_flooded(self.0) } else { self.0 = 0; false }
    }
}

async fn collect_body_capped(body: Incoming, max_bytes: usize, read_body_ms: u64) -> Result<Vec<u8>, DomainError> {
    let mut pinned = Box::pin(body);
    let mut out = Vec::new();
    let mut empty_run = EmptyDataRun::new();
    let collecting = std::future::poll_fn(|cx| loop {
        match pinned.as_mut().poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Ok(data) = frame.into_data() {
                    if empty_run.note(data.len()) {
                        return Poll::Ready(Err(DomainError::new(
                            orion_contracts::ErrorKind::BadRequest,
                            "H2C_EMPTY_DATA_FLOOD",
                            "consecutive empty DATA frames exceed protocol cap",
                        )));
                    }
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
    body_mode: crate::http_io::ResponseBodyMode,
) -> hyper::Response<OwnedBody> {
    let is_head = matches!(body_mode, crate::http_io::ResponseBodyMode::HeadOnly);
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
    let problem_body = error_body_correlated(error, request_id, ts_ms);
    let builder = if is_head {
        builder.header(hyper::header::CONTENT_LENGTH, problem_body.len())
    } else {
        builder
    };
    match builder.body(OwnedBody::new(if is_head { Vec::new() } else { problem_body })) {
        Ok(response) => response,
        Err(_err) => match hyper::Response::builder()
            .status(status)
            .body(OwnedBody::new(Vec::new()))
        {
            Ok(response) => response,
            Err(_fallback_err) => hyper::Response::new(OwnedBody::new(Vec::new())),
        },
    }
}

/// HTTP/2 service over the same dispatch the socket path uses.
#[derive(Clone)]
pub(crate) struct H2Service {
    peer: SocketAddr,
    mux: Arc<ProtocolMux>,
    invoker: Arc<dyn OperationInvoker>,
    factory: Arc<dyn Fn() -> Pipeline + Send + Sync>,
    admission: Option<ConnectionAdmission>,
    policies: Arc<RoutePolicies>,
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
        let template = if self.policies.metrics_opt_ins.status {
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
        } else if status == 404 && !capture.has_template && self.policies.telemetry_gate.is_on() {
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

    #[expect(clippy::too_many_arguments, reason = "pre-dispatch context mirrors the caller state")]
    async fn collect_request_body(
        &self,
        body: Incoming,
        headers: &mut std::collections::BTreeMap<String, String>,
        req_id: &str,
        req_id_probe: &HttpRequest,
        max_bytes: usize,
        started: std::time::Instant,
        ts_ms: u64,
    ) -> Result<Vec<u8>, Box<hyper::Response<OwnedBody>>> {
        let body = match collect_body_capped(body, max_bytes, self.policies.timeouts.read_body_ms).await {
            Ok(body) => body,
            Err(error) => {
                let status = error.kind().http_status();
                self.policies.record_http_outcome(status, started);
                crate::request_hooks::emit_pre_dispatch_rejection(self.hooks.as_ref(), Some(req_id), status, &error);
                let resp_len = error_body_correlated(&error, req_id, ts_ms).len();
                self.emit_pre_dispatch_access_log(Some(req_id_probe), status, started, resp_len, error.code());
                return Err(Box::new(problem_response(status, &error, req_id, ts_ms, self.transport_security, crate::http_io::ResponseBodyMode::for_method(&req_id_probe.method))));
            }
        };
        match crate::http_gunzip::decode_gzip_if_needed(headers, body, max_bytes, &self.policies.request_decoders) {
            Ok(body) => Ok(body),
            Err(error) => {
                let status = error.kind().http_status();
                Err(Box::new(problem_response(status, &error, req_id, ts_ms, self.transport_security, crate::http_io::ResponseBodyMode::for_method(&req_id_probe.method))))
            }
        }
    }

    async fn handle(&self, request: hyper::Request<Incoming>) -> hyper::Response<OwnedBody> {
        let started = std::time::Instant::now();
        let ts_ms = crate::access_log::unix_ms_u64();
        let _in_flight = crate::http_metrics::InFlightGuard::new(self.policies.telemetry_gate);
        let _request_guard = match self.admission.as_ref().map(ConnectionAdmission::start_request) {
            Some(Ok(guard)) => Some(guard),
            Some(Err(error)) => {
                let status = error.kind().http_status();
                let req_id = format!("req-{ts_ms:016x}");
                self.policies.record_http_outcome(status, started);
                crate::request_hooks::emit_pre_dispatch_rejection(self.hooks.as_ref(), Some(&req_id), status, &error);
                let resp_len = error_body_correlated(&error, &req_id, ts_ms).len();
                self.emit_pre_dispatch_access_log(None, status, started, resp_len, error.code());
                return problem_response(status, &error, &req_id, ts_ms, self.transport_security, crate::http_io::ResponseBodyMode::for_method(request.method().as_str()));
            }
            None => None,
        };
        let (parts, body) = request.into_parts();
        let mut headers = hyper_headers_to_map(&parts.headers);
        let accept_encoding = headers.get("accept-encoding").cloned();
        let path = parts
            .uri
            .path_and_query()
            .map_or("/", |p| p.as_str())
            .to_owned();
        let req_id_probe = HttpRequest { method: parts.method.as_str().to_owned(), path: path.clone(), headers: headers.clone(), body: Vec::new(), is_http2: true };
        let req_id = crate::request_hooks::request_id_from_mode(&req_id_probe, self.policies.request_id_mode);
        let max_bytes = (self.factory)().effective_max_body_bytes(&path);
        let body = match self.collect_request_body(body, &mut headers, &req_id, &req_id_probe, max_bytes, started, ts_ms).await {
            Ok(body) => body,
            Err(response) => return *response,
        };
        let mut http_request = HttpRequest {
            method: parts.method.as_str().to_owned(),
            path,
            headers,
            body,
            is_http2: true,
        };
        let req_id = crate::request_hooks::normalize_request_id(&mut http_request, self.policies.request_id_mode);
        if let Err(error) = crate::http_dispatch::sanitize_inbound(&mut http_request, self.peer, &self.policies) {
            let status = error.kind().http_status();
            self.policies.record_http_outcome(status, started);
            crate::request_hooks::emit_pre_dispatch_rejection(self.hooks.as_ref(), Some(&req_id), status, &error);
            let resp_len = error_body_correlated(&error, &req_id, ts_ms).len();
            self.emit_pre_dispatch_access_log(Some(&http_request), status, started, resp_len, error.code());
            return problem_response(status, &error, &req_id, ts_ms, self.transport_security, crate::http_io::ResponseBodyMode::for_method(&http_request.method));
        }
        let mut shed_permit = match self.admit_shed(&http_request, &req_id, ts_ms, started) {
            Ok(permit) => permit,
            Err(response) => return *response,
        };
        let observability = self.begin_observability(&http_request);
        let budget_ms = crate::http_dispatch::transport_request_budget_ms(&self.policies, &http_request);
        let destroy_emitted = self.hooks.as_ref().map(|_| Arc::new(std::sync::atomic::AtomicBool::new(false))); let query_credential_slot = Some(Arc::new(std::sync::atomic::AtomicBool::new(false)));
        let dispatch_fut = crate::request_hooks::dispatch_with_hooks_tracked(
            &self.mux,
            self.invoker.as_ref(),
            self.factory.as_ref(),
            &mut http_request,
            self.peer,
            &self.policies,
            &self.cancellation,
            self.hooks.clone(),
            None,
            destroy_emitted.clone(),
            None, query_credential_slot.clone(), &req_id,
        );
        let outcome = match budget_ms {
            Some(ms) => match tokio::time::timeout(Duration::from_millis(ms), dispatch_fut).await {
                Ok(res) => res,
                Err(_elapsed) => {
                    self.policies.record_http_outcome(504, started);
                    crate::request_hooks::emit_panicked_dispatch_once(
                        self.hooks.as_ref(),
                        &req_id,
                        504,
                        "H2C_REQUEST_TIMEOUT",
                        destroy_emitted.as_deref(),
                    );
                    Err(DomainError::new(orion_contracts::ErrorKind::Timeout, "H2C_REQUEST_TIMEOUT", "request timed out"))
                }
            },
            None => dispatch_fut.await,
        };
        crate::load_shedder::complete_permit(shed_permit.take(), crate::load_shedder::outcome_status(&outcome), u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX));
        let (response, status, response_bytes, error_code) =
            self.finish_h2c_response(outcome, accept_encoding.as_deref(), &http_request.headers, &req_id, ts_ms, crate::http_io::ResponseBodyMode::for_method(&http_request.method), started, query_credential_slot.as_ref());
        self.finish_observability(&observability, started, status, response_bytes, error_code.as_deref());
        response
    }

    fn admit_shed(
        &self,
        http_request: &HttpRequest,
        req_id: &str,
        ts_ms: u64,
        started: std::time::Instant,
    ) -> Result<Option<crate::load_shedder::LoadShedPermit>, Box<hyper::Response<OwnedBody>>> {
        match crate::load_shedder::admit_policies(&self.policies, ts_ms, &http_request.path, &http_request.headers, self.peer) {
            Ok(permit) => Ok(permit),
            Err(error) => {
                let status = error.kind().http_status();
                self.policies.record_http_outcome(status, started);
                crate::request_hooks::emit_pre_dispatch_rejection(self.hooks.as_ref(), Some(req_id), status, &error);
                let resp_len = error_body_correlated(&error, req_id, ts_ms).len();
                self.emit_pre_dispatch_access_log(Some(http_request), status, started, resp_len, error.code());
                Err(Box::new(problem_response(status, &error, req_id, ts_ms, self.transport_security, crate::http_io::ResponseBodyMode::for_method(&http_request.method))))
            }
        }
    }
}
