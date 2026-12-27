//! Live HTTP/3 QUIC listener loop over `orion-transport-h3` (`feature = "http3"`).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use orion_contracts::{CancellationToken, DomainError, ErrorKind, OperationInvoker};
use orion_runtime::HookRegistry;
use orion_transport_h3::quic::{QuicEndpointConfig, QuicServer};
use orion_transport_h3::wire::{H3StreamError, read_h3_request, send_h3_response};
use orion_transport_h3::{AltSvcConfig, BindAddressUdp, QpackGuard};
use tokio::sync::Notify;

use crate::access_log::{capture_log_fields, elapsed_ms, hex_bytes, record_http_outcome, unix_ms_u64};
use crate::http_dispatch::{DispatchResult, error_body_correlated, sanitize_inbound};
use crate::http_drain;
use crate::http_metrics::{InFlightGuard, record_route_status};
use crate::http_server::{HttpRequest, maybe_compress_response, wait_cancelled};
use orion_mux::mux::ProtocolMux;
use crate::pipeline::Pipeline;
use crate::request_hooks::{
    dispatch_with_hooks_tracked, emit_panicked_dispatch_once, emit_pre_dispatch_rejection,
};
use crate::route_policies::RoutePolicies;
use crate::server_span::{ServerSpanCapture, route_template, static_method};

#[cfg(test)]
impl H3ServeState {
    pub(crate) fn test_state(policies: RoutePolicies, invoker: Arc<dyn OperationInvoker>) -> Self {
        Self {
            mux: Arc::new(orion_mux::mux::ProtocolMux::new()),
            invoker,
            factory: Arc::new(crate::pipeline::Pipeline::new),
            admission: None,
            policies,
            cancellation: orion_contracts::CancellationToken::new(),
            hooks: None,
            alt_svc: String::new(),
            qpack: QpackGuard::default(),
            active_streams: Arc::new(AtomicUsize::new(0)),
            stream_done: Arc::new(Notify::new()),
        }
    }
}

#[derive(Clone)]
pub(crate) struct H3ServeState {
    mux: Arc<ProtocolMux>,
    invoker: Arc<dyn OperationInvoker>,
    factory: Arc<dyn Fn() -> Pipeline + Send + Sync>,
    admission: Option<crate::admission::ConnectionAdmission>,
    policies: RoutePolicies,
    cancellation: CancellationToken,
    hooks: Option<Arc<HookRegistry>>,
    alt_svc: String,
    qpack: QpackGuard,
    active_streams: Arc<AtomicUsize>,
    stream_done: Arc<Notify>,
}

struct ActiveStreamGuard {
    counter: Arc<AtomicUsize>,
    notify: Arc<Notify>,
}

impl ActiveStreamGuard {
    fn acquire(counter: &Arc<AtomicUsize>, notify: &Arc<Notify>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self {
            counter: Arc::clone(counter),
            notify: Arc::clone(notify),
        }
    }
}

impl Drop for ActiveStreamGuard {
    fn drop(&mut self) {
        if self.counter.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.notify.notify_waiters();
        }
    }
}

/// Serves an HTTP/3 QUIC listener on `addr` using `orion-transport-h3` until cancelled.
///
/// # Errors
/// Returns [`DomainError`] if TLS PEM material is missing/invalid or binding fails.
#[expect(clippy::too_many_arguments, reason = "listener wiring mirrors serve_https plus h3_tls")]
pub(crate) async fn serve_h3_with_drain_ms(
    addr: SocketAddr,
    h3_tls: Option<(Vec<u8>, Vec<u8>)>,
    mux: Arc<ProtocolMux>,
    invoker: Arc<dyn OperationInvoker>,
    factory: Arc<dyn Fn() -> Pipeline + Send + Sync>,
    admission: Option<crate::admission::ConnectionAdmission>,
    policies: RoutePolicies,
    cancellation: CancellationToken,
    hooks: Option<Arc<HookRegistry>>,
    shutdown_drain_ms: u64,
) -> Result<(), DomainError> {
    let Some((cert_pem, key_pem)) = h3_tls else {
        return Err(DomainError::new(
            ErrorKind::InvalidInput,
            "H3_TLS_REQUIRED",
            "UDP HTTP/3 listener requires TLS certificate and key PEM",
        ));
    };
    let quic_cfg = QuicEndpointConfig {
        bind: BindAddressUdp { addr },
        idle_timeout_ms: policies.timeouts.idle_keepalive_ms.max(1),
        ..QuicEndpointConfig::default()
    };
    let server = Arc::new(QuicServer::bind(&quic_cfg, &cert_pem, &key_pem)?);
    let bound_port = server.local_addr().port();
    if let Some(ref registry) = hooks {
        let _ = registry.emit_listener_ready_once_with_addr(&server.local_addr().to_string());
    }
    let state = H3ServeState {
        mux, invoker, factory, admission,
        policies: policies.clone(), cancellation: cancellation.clone(), hooks: hooks.clone(),
        alt_svc: AltSvcConfig { port: bound_port, max_age_secs: 86_400 }.header_value(),
        qpack: QpackGuard::default(), active_streams: Arc::new(AtomicUsize::new(0)), stream_done: Arc::new(Notify::new()),
    };
    loop {
        tokio::select! {
            incoming = server.accept_incoming() => {
                let Some((peer, incoming)) = incoming else {
                    break;
                };
                let conn_guard = match state.admission.as_ref().map(crate::admission::ConnectionAdmission::accept) {
                    Some(Ok(guard)) => Some(guard),
                    Some(Err(_err)) => {
                        drop(crate::http_metrics::ConnectionCountGuard::new());
                        drop(incoming);
                        continue;
                    }
                    None => None,
                };
                let conn_state = state.clone();
                tokio::spawn(async move {
                    let _count_guard = crate::http_metrics::ConnectionCountGuard::new();
                    Box::pin(handle_h3_connection(conn_state, peer, incoming, conn_guard)).await;
                });
            }
            () = wait_cancelled(&cancellation) => {
                if let Some(ref registry) = hooks {
                    let _ = registry.emit_pre_shutdown_once_with_signal("cancellation");
                }
                http_drain::drain(&state.mux, #[cfg(feature = "wss")] policies.wss.as_deref(), shutdown_drain_ms).await;
                wait_active_streams(&state.active_streams, &state.stream_done, shutdown_drain_ms).await;
                server.close();
                return Ok(());
            }
        }
    }
    Ok(())
}

async fn wait_active_streams(active: &AtomicUsize, notify: &Notify, drain_ms: u64) {
    let _ = tokio::time::timeout(Duration::from_millis(drain_ms.max(1)), async {
        loop {
            let notified = notify.notified();
            if active.load(Ordering::Acquire) == 0 { return; }
            notified.await;
        }
    }).await;
}

async fn handle_h3_connection(state: H3ServeState, peer: SocketAddr, incoming: orion_transport_h3::quic::IncomingConnection, _conn_guard: Option<crate::admission::ConnectionGuard>) {
    let Ok(mut h3_conn) = QuicServer::upgrade_incoming(incoming).await else { return };
    loop {
        tokio::select! {
            next = h3_conn.accept() => {
                match next {
                    Ok(Some(resolver)) => {
                        let stream_state = state.clone();
                        tokio::spawn(async move {
                            let Ok((req, stream)) = resolver.resolve_request().await else { return };
                            let _active = ActiveStreamGuard::acquire(&stream_state.active_streams, &stream_state.stream_done);
                            handle_h3_stream(&stream_state, peer, req, stream).await;
                        });
                    }
                    Ok(None) | Err(_) => break,
                }
            }
            () = wait_cancelled(&state.cancellation) => { let _ = h3_conn.shutdown(0).await; break; }
        }
    }
}

fn h3_security_headers(existing: &mut BTreeMap<String, String>, alt_svc: &str) {
    let defaults = orion_security::SecurityHeadersPolicy {
        hsts_max_age_secs: Some(31_536_000),
        ..orion_security::SecurityHeadersPolicy::default()
    };
    for (name, value) in defaults.render_headers() {
        let lower = name.to_ascii_lowercase();
        if !existing.keys().any(|k| k.eq_ignore_ascii_case(&lower)) {
            existing.insert(lower, orion_security::HeaderSanitize::sanitize_component(&value));
        }
    }
    if !existing.keys().any(|k| k.eq_ignore_ascii_case("alt-svc")) {
        existing.insert(String::from("alt-svc"), String::from(alt_svc));
    }
}

fn emit_pre_dispatch_log(policies: &RoutePolicies, request: Option<&HttpRequest>, request_id: &str, status: u16, started: Instant, response_bytes: usize, error_code: &str) {
    if let Some(runtime) = &policies.access_log {
        let mut captured = request.map(capture_log_fields);
        if let Some(cap) = &mut captured { request_id.clone_into(&mut cap.request_id); }
        let fallback = crate::access_log::LogCapture { method: String::new(), path: String::new(), request_id: request_id.to_owned(), trace_id: String::new(), span_id: String::new(), request_body_bytes: 0, subject: None, is_sse: false };
        let captured = captured.as_ref().or(Some(&fallback));
        runtime.emit_captured(captured, status, elapsed_ms(started), u64::try_from(response_bytes).unwrap_or(u64::MAX), Some(error_code));
    }
}

/// HEAD suppression for HTTP/3: empty wire body with the original length.
///
/// The computed length wins; a declared `content-length` only fills in
/// when an upstream stage already stripped the body.
pub(crate) fn head_suppressed_body<'a>(body: &'a [u8], headers: &mut BTreeMap<String, String>, body_mode: crate::http_io::ResponseBodyMode) -> &'a [u8] {
    if !matches!(body_mode, crate::http_io::ResponseBodyMode::HeadOnly) {
        return body;
    }
    let computed = body.len();
    let len = if computed > 0 { computed.to_string() } else { headers.get("content-length").cloned().unwrap_or_else(|| computed.to_string()) };
    headers.insert(String::from("content-length"), len);
    &[]
}

async fn send_h3_problem<S>(
    stream: &mut orion_transport_h3::wire::H3Stream<S>,
    status: u16,
    error: &DomainError,
    req_id: &str,
    ts_ms: u64,
    alt_svc: &str,
    body_mode: crate::http_io::ResponseBodyMode,
) where
    S: orion_transport_h3::wire::H3SendStream,
{
    let mut headers = BTreeMap::from([(String::from("content-type"), String::from("application/problem+json")), (String::from("x-request-id"), String::from(req_id)), (String::from("x-timestamp-ms"), ts_ms.to_string())]);
    h3_security_headers(&mut headers, alt_svc);
    let body = error_body_correlated(error, req_id, ts_ms);
    let wire_body: &[u8] = head_suppressed_body(&body, &mut headers, body_mode);
    let _ = send_h3_response(stream, status, &headers, wire_body).await;
}

async fn read_validated_h3_request<S>(
    state: &H3ServeState,
    peer: SocketAddr,
    req: &orion_transport_h3::wire::HttpHeadRequest,
    stream: &mut orion_transport_h3::wire::H3Stream<S>,
    started: Instant,
    ts_ms: u64,
) -> Option<(HttpRequest, String, Option<String>)>
where
    S: orion_transport_h3::wire::H3RecvSendStream,
{
    let path_probe = orion_transport_h3::wire::request_path_and_query(req);
    let req_probe = HttpRequest {
        method: req.method().as_str().to_owned(),
        path: path_probe.clone(),
        headers: BTreeMap::new(),
        body: Vec::new(),
        is_http2: true,
    };
    let req_id = crate::request_hooks::request_id_from_mode(&req_probe, state.policies.request_id_mode);
    let max_body = (state.factory)().effective_max_body_bytes(&path_probe);
    let incoming = match read_h3_request(
        stream,
        req,
        state.qpack.max_field_section_size,
        max_body,
        state.policies.timeouts.read_body_ms,
    )
    .await
    {
        Ok(parsed) => parsed,
        Err(err) => {
            let (status, domain_err) = match err {
                H3StreamError::HeaderTooLarge => (431, DomainError::new(ErrorKind::InvalidInput, "H3_HEADER_TOO_LARGE", "HTTP/3 header section exceeds QPACK cap")),
                H3StreamError::BodyTooLarge => (413, DomainError::new(ErrorKind::PayloadTooLarge, "H3_BODY_TOO_LARGE", "HTTP/3 request body too large")),
                H3StreamError::BodyTimeout => (408, DomainError::new(ErrorKind::RequestTimeout, "H3_BODY_TIMEOUT", "HTTP/3 request body reading timed out")),
                _ => return None,
            };
            record_http_outcome(status, started);
            emit_pre_dispatch_rejection(state.hooks.as_ref(), Some(&req_id), status, &domain_err);
            let resp_len = error_body_correlated(&domain_err, &req_id, ts_ms).len();
            emit_pre_dispatch_log(&state.policies, Some(&req_probe), &req_id, status, started, resp_len, domain_err.code());
            send_h3_problem(stream, status, &domain_err, &req_id, ts_ms, &state.alt_svc, crate::http_io::ResponseBodyMode::for_method(&req_probe.method)).await;
            return None;
        }
    };
    let accept_encoding = incoming.headers.get("accept-encoding").cloned();
    let mut http_request = HttpRequest {
        method: incoming.method,
        path: incoming.path,
        headers: incoming.headers,
        body: incoming.body,
        is_http2: true,
    };
    let req_id = crate::request_hooks::normalize_request_id(&mut http_request, state.policies.request_id_mode);
    if let Err(error) = sanitize_inbound(&mut http_request, peer, &state.policies) {
        let status = error.kind().http_status();
        record_http_outcome(status, started);
        emit_pre_dispatch_rejection(state.hooks.as_ref(), Some(&req_id), status, &error);
        let resp_len = error_body_correlated(&error, &req_id, ts_ms).len();
        emit_pre_dispatch_log(&state.policies, Some(&http_request), &req_id, status, started, resp_len, error.code());
        send_h3_problem(stream, status, &error, &req_id, ts_ms, &state.alt_svc, crate::http_io::ResponseBodyMode::for_method(&http_request.method)).await;
        return None;
    }
    Some((http_request, req_id, accept_encoding))
}

#[expect(clippy::too_many_arguments, reason = "observability context mirrors caller state")]
fn finish_h3_observability(state: &H3ServeState, request: &HttpRequest, started: Instant, status: u16, resp_len: u64, error_code: Option<&str>, span: Option<ServerSpanCapture>, request_id: &str) {
    let mut obs_log = state.policies.access_log.as_ref().map(|_| capture_log_fields(request));
    if let Some(captured) = &mut obs_log {
        request_id.clone_into(&mut captured.request_id);
    }
    if let (Some(captured), Some(span_ref)) = (&mut obs_log, &span) {
        captured.span_id = hex_bytes(&span_ref.context().span_id);
        if captured.trace_id.is_empty() {
            captured.trace_id = hex_bytes(&span_ref.context().trace_id);
        }
    }
    let template = if state.policies.metrics_opt_ins.status {
        route_template(&state.mux, &request.method, &request.path)
    } else {
        None
    };
    let has_template = template.is_some() || state.mux.has_route_template(&request.method, &request.path);
    let obs_method = static_method(&request.method);
    if state.policies.red_metrics { record_http_outcome(status, started); }
    if let Some(runtime) = &state.policies.access_log {
        runtime.emit_captured(obs_log.as_ref(), status, elapsed_ms(started), resp_len, error_code);
    }
    if let Some(span_ref) = span {
        span_ref.finish(status);
    }
    if let Some(tpl) = template {
        record_route_status(tpl, obs_method, status);
    } else if status == 404 && !has_template {
        orion_contracts::record_unmatched();
    }
}

pub(crate) async fn dispatch_h3_isolated(
    state: &H3ServeState,
    http_request: &HttpRequest,
    peer: SocketAddr,
    req_id: &str,
    query_credential_slot: Arc<std::sync::atomic::AtomicBool>,
) -> DispatchResult {
    let started = std::time::Instant::now();
    let mut shed_permit = match crate::load_shedder::admit_policies(&state.policies, crate::access_log::unix_ms_u64(), &http_request.path, &http_request.headers, peer) {
        Ok(permit) => permit,
        Err(error) => return Err(error),
    };
    let budget_ms = crate::http_dispatch::transport_request_budget_ms(&state.policies, http_request);
    if matches!(state.policies.dispatch_profile, crate::server_config::DispatchProfile::Inline) {
        let destroy_emitted = state.hooks.as_ref().map(|_| Arc::new(std::sync::atomic::AtomicBool::new(false))); let tracked_destroy = destroy_emitted.clone();
        let mut owned_request = http_request.clone();
        let dispatch = dispatch_with_hooks_tracked(
            &state.mux,
            state.invoker.as_ref(),
            state.factory.as_ref(),
            &mut owned_request,
            peer,
            &state.policies,
            &state.cancellation,
            state.hooks.clone(),
            None,
            tracked_destroy,
            None,
            Some(Arc::clone(&query_credential_slot)),
            req_id,
        );
        let result = match budget_ms {
            Some(ms) => match tokio::time::timeout(Duration::from_millis(ms), dispatch).await {
                Ok(result) => result,
                Err(_elapsed) => {
                    emit_panicked_dispatch_once(state.hooks.as_ref(), req_id, 504, "H3_REQUEST_TIMEOUT", destroy_emitted.as_deref());
                    Err(DomainError::new(ErrorKind::Timeout, "H3_REQUEST_TIMEOUT", "request timed out"))
                }
            },
            None => dispatch.await,
        };
        crate::load_shedder::complete_permit(shed_permit.take(), crate::load_shedder::outcome_status(&result), u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX));
        return result;
    }
    let destroy_emitted = state.hooks.as_ref().map(|_| Arc::new(std::sync::atomic::AtomicBool::new(false))); let tracked_destroy = destroy_emitted.clone();
    let mux = Arc::clone(&state.mux); let invoker = Arc::clone(&state.invoker);
    let factory = Arc::clone(&state.factory);
    let mut req_clone = http_request.clone();
    let policies = state.policies.clone();
    let cancellation = state.cancellation.clone();
    let hooks = state.hooks.clone(); let query_slot = Arc::clone(&query_credential_slot);
    let req_id_owned = req_id.to_owned();
    let joined = tokio::spawn(async move {
        dispatch_with_hooks_tracked(
            &mux,
            invoker.as_ref(),
            factory.as_ref(),
            &mut req_clone,
            peer,
            &policies,
            &cancellation,
            hooks,
            None,
            tracked_destroy,
            None,
            Some(query_slot),
            &req_id_owned,
        )
        .await
    });
    let joined_outcome = match budget_ms {
        Some(ms) => tokio::time::timeout(Duration::from_millis(ms), joined).await,
        None => Ok(joined.await),
    };
    match joined_outcome {
        Ok(Ok(result)) => {
            crate::load_shedder::complete_permit(shed_permit.take(), crate::load_shedder::outcome_status(&result), u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX));
            result
        }
        Ok(Err(_panicked)) => {
            emit_panicked_dispatch_once(state.hooks.as_ref(), req_id, 500, "H3_HANDLER_PANIC", destroy_emitted.as_deref());
            Err(DomainError::new(ErrorKind::Internal, "H3_HANDLER_PANIC", "request handler panicked"))
        }
        Err(_elapsed) => {
            emit_panicked_dispatch_once(state.hooks.as_ref(), req_id, 504, "H3_REQUEST_TIMEOUT", destroy_emitted.as_deref());
            Err(DomainError::new(ErrorKind::Timeout, "H3_REQUEST_TIMEOUT", "request timed out"))
        }
    }
}

async fn handle_h3_stream<S>(
    state: &H3ServeState,
    peer: SocketAddr,
    req: orion_transport_h3::wire::HttpHeadRequest,
    mut stream: orion_transport_h3::wire::H3Stream<S>,
) where
    S: orion_transport_h3::wire::H3RecvSendStream,
{
    let started = Instant::now();
    let ts_ms = unix_ms_u64();
    let _in_flight = InFlightGuard::new();
    let _req_guard = match state.admission.as_ref().map(crate::admission::ConnectionAdmission::start_request) {
        Some(Ok(guard)) => Some(guard),
        Some(Err(error)) => {
            let status = error.kind().http_status();
            let req_id = format!("req-{ts_ms:016x}");
            record_http_outcome(status, started);
            emit_pre_dispatch_rejection(state.hooks.as_ref(), Some(&req_id), status, &error);
            let resp_len = error_body_correlated(&error, &req_id, ts_ms).len();
            emit_pre_dispatch_log(&state.policies, None, &req_id, status, started, resp_len, error.code());
            send_h3_problem(&mut stream, status, &error, &req_id, ts_ms, &state.alt_svc, crate::http_io::ResponseBodyMode::for_method(req.method().as_str())).await;
            return;
        }
        None => None,
    };
    let Some((http_request, req_id, accept_encoding)) =
        read_validated_h3_request(state, peer, &req, &mut stream, started, ts_ms).await
    else {
        return;
    };
    let span = state.policies.span_exporter.as_ref().map(|runtime| ServerSpanCapture::capture(&http_request, &state.mux, runtime.clone()));
    let query_credential_slot = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let outcome = dispatch_h3_isolated(state, &http_request, peer, &req_id, Arc::clone(&query_credential_slot)).await;
    let (status, resp_len, error_code) = match outcome {
        Ok((status, body, mut response_headers)) => {
            crate::http_dispatch::take_early_hints(&mut response_headers);
            response_headers.entry(String::from("x-request-id")).or_insert_with(|| req_id.clone());
            response_headers.entry(String::from("x-timestamp-ms")).or_insert_with(|| ts_ms.to_string());
            if let Some((name, value)) = crate::http_dispatch::response_time_header(state.policies.response_time_header_mode, started) {
                crate::http_dispatch::join_list_header(&mut response_headers, name, &value);
            }
            if query_credential_slot.load(std::sync::atomic::Ordering::SeqCst) { crate::http_dispatch::mark_cache_control_private(&mut response_headers); }
            for (name, value) in state.policies.security_headers_for(orion_security::TransportPosture::Tls) {
                response_headers.entry(name.clone()).or_insert_with(|| value.clone());
            }
            let body = maybe_compress_response(Some(&state.policies), status, accept_encoding.as_deref(), http_request.headers.get("cache-control").map(String::as_str), http_request.headers.get("range").map(String::as_str), &mut response_headers, body);
            h3_security_headers(&mut response_headers, &state.alt_svc);
            let wire_body: &[u8] = head_suppressed_body(&body, &mut response_headers, crate::http_io::ResponseBodyMode::for_method(&http_request.method));
            let _ = send_h3_response(&mut stream, status, &response_headers, wire_body).await;
            (status, u64::try_from(body.len()).unwrap_or(u64::MAX), None)
        }
        Err(error) => {
            let status = error.kind().http_status();
            let resp_body = error_body_correlated(&error, &req_id, ts_ms);
            send_h3_problem(&mut stream, status, &error, &req_id, ts_ms, &state.alt_svc, crate::http_io::ResponseBodyMode::for_method(&http_request.method)).await;
            (status, u64::try_from(resp_body.len()).unwrap_or(u64::MAX), Some(error.code().to_owned()))
        }
    };
    finish_h3_observability(state, &http_request, started, status, resp_len, error_code.as_deref(), span, &req_id);
}
