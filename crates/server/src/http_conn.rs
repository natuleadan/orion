//! Persistent HTTP/1.1 connection loop, live WebSocket sessions, and live SSE streaming.

use std::net::SocketAddr;

use orion_contracts::CancellationToken;

use crate::access_log::{
    LogCapture, capture_log_fields, elapsed_ms,
    reject_observed_with_security_mode, reject_observed_with_version, unix_ms_u64,
};
use crate::admission::ConnectionGuard;
use crate::http_dispatch::{
    correlation_headers, error_body_correlated, finish_connection, sanitize_inbound,
};
use crate::http_io::{
    ConnectionDisposition, HeaderTimer, ReadOptions, ReadRequestOutcome, RequestSlot,
    ResponseBodyMode, ResponseVersion, read_request_buffered_with_continue,
};
use crate::http_server::HttpRequest;
use crate::http_targets::ConnectionTargets;
use crate::pipeline::HttpKeepAliveBuffer;
#[path = "http_conn_helpers.rs"]
mod helpers_impl;
pub(crate) use helpers_impl::{header_requests_close, rejection_version_for, trim_head_scratch};

/// Computes whether the persistent socket may remain open after this exchange.
pub(crate) fn compute_disposition(
    request: &HttpRequest,
    request_count: usize,
    cancellation: &CancellationToken,
    max_keepalive_requests: usize,
) -> ConnectionDisposition {
    if cancellation.is_cancelled()
        || request_count.saturating_add(1) >= max_keepalive_requests
        || header_requests_close(&request.headers)
    {
        ConnectionDisposition::Close
    } else {
        ConnectionDisposition::KeepAlive
    }
}

#[expect(clippy::too_many_arguments, reason = "correlated error writer carries request logging and body mode")]
async fn write_correlated_error<S: tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    status: u16,
    error: &orion_contracts::DomainError,
    req_id: &str,
    log_capture: Option<&LogCapture>,
    started: std::time::Instant,
    targets: &ConnectionTargets,
    request_headers: &std::collections::BTreeMap<String, String>,
    body_mode: ResponseBodyMode,
) {
    let ts_ms = unix_ms_u64();
    let body = error_body_correlated(error, req_id, ts_ms);
    let mut headers = correlation_headers(req_id, ts_ms);
    headers.insert(String::from("content-type"), String::from("application/problem+json"));
    for (name, value) in crate::http_dispatch::auth_challenge_headers(targets.policies.auth_challenge_mode, targets.policies.basic_realm.as_deref(), request_headers, status, &targets.policies.auth_challenge_extras) {
        headers.insert(name, value);
    }
    if let Some(server) = &targets.policies.writer.server_header {
        headers.entry(String::from("server")).or_insert_with(|| server.clone());
    }
    let mut options = crate::http_io::ResponseWriteOptions::http11(
        targets.transport_security,
        targets.policies.timeouts,
        ConnectionDisposition::Close,
    )
    .with_body_mode(body_mode);
    options.omit_date = targets.policies.writer.no_default_date;
    options.omit_default_content_type = targets.policies.writer.no_default_content_type;
    let _ = crate::http_io::write_response_with_version(stream, status, &body, &headers, options).await;
    if let Some(runtime) = &targets.policies.access_log {
        runtime.emit_captured(
            log_capture,
            status,
            elapsed_ms(started),
            u64::try_from(body.len()).unwrap_or(u64::MAX),
            Some(error.code()),
        );
    }
}

#[cfg(feature = "wss")]
enum LiveProtocol {
    Handled,
    PassThrough,
}

#[cfg(feature = "wss")]
async fn try_handle_live_wss<S>(
    stream: &mut S,
    request: &HttpRequest,
    req_id: &str,
    log_capture: Option<&LogCapture>,
    started: std::time::Instant,
    targets: &ConnectionTargets,
) -> LiveProtocol
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
{
    use tokio::io::AsyncWriteExt as _;

    let Some(gateway) = targets.policies.wss.as_ref() else {
        return LiveProtocol::PassThrough;
    };
    #[cfg(feature = "auth")]
    let subject_res = {
        let mode = if gateway.allows_anonymous_upgrade() {
            crate::wss_session::UpgradeAuth::AnonymousAllowed
        } else {
            crate::wss_session::UpgradeAuth::Required
        };
        crate::wss_session::resolve_upgrade_subject(request, targets.policies.auth.as_deref(), mode)
    };
    #[cfg(not(feature = "auth"))]
    let subject_res = crate::wss_session::resolve_upgrade_subject(
        request,
        crate::wss_session::UpgradeAuth::Required,
    );
    let subject = match subject_res {
        Ok(sub) => sub,
        Err(err) => {
            let status = err.kind().http_status();
            crate::request_hooks::emit_pre_dispatch_rejection(
                targets.hooks.as_ref(),
                Some(req_id),
                status,
                &err,
            );
            write_correlated_error(stream, status, &err, req_id, log_capture, started, targets, &request.headers, ResponseBodyMode::for_method(&request.method))
                .await;
            return LiveProtocol::Handled;
        }
    };
    let Some(res) = gateway.dispatch_upgrade_with_client(
        request,
        &subject,
        crate::wss_session::unix_now_ms(),
    ) else {
        return LiveProtocol::PassThrough;
    };
    match res {
        Ok((upgrade, client_id)) => {
            if stream.write_all(&upgrade.body).await.is_err() || stream.flush().await.is_err() {
                return LiveProtocol::Handled;
            }
            if let Some(runtime) = &targets.policies.access_log {
                runtime.emit_captured(
                    log_capture,
                    upgrade.status,
                    elapsed_ms(started),
                    u64::try_from(upgrade.body.len()).unwrap_or(u64::MAX),
                    None,
                );
            }
            crate::wss_session::run_wss_session(
                stream,
                std::sync::Arc::clone(gateway),
                client_id,
                targets.cancellation.clone(),
            )
            .await;
            LiveProtocol::Handled
        }
        Err(err) => {
            let status = err.kind().http_status();
            crate::request_hooks::emit_pre_dispatch_rejection(
                targets.hooks.as_ref(),
                Some(req_id),
                status,
                &err,
            );
            reject_observed_with_security_mode(
                stream,
                targets.policies.access_log.as_ref(),
                log_capture,
                started,
                status,
                &err,
                targets.transport_security,
                ResponseBodyMode::for_method(&request.method),
                ResponseVersion::Http11,
                targets.policies.telemetry_gate,
            )
            .await;
            LiveProtocol::Handled
        }
    }
}

#[cfg(feature = "rest-formats")]
async fn try_handle_live_sse<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    request: &HttpRequest,
    req_id: &str,
    mut log_capture: Option<LogCapture>,
    started: std::time::Instant,
    targets: &ConnectionTargets,
) -> bool {
    if request.method != "GET" {
        return false;
    }
    let Some(hub) = targets.policies.sse_hub.as_ref() else {
        return false;
    };
    let path_only = request.path.split('?').next().unwrap_or(&request.path);
    if !hub.has_channel(path_only) {
        return false;
    }
    #[cfg(feature = "auth")]
    if let Some(router) = targets.policies.auth.as_deref() {
        let bearer = request
            .headers
            .get("authorization")
            .and_then(|v| crate::pipeline_auth::bearer_scheme_token(v));
        let api_key = request.headers.get("x-api-key").map(String::as_str);
        let internal = request.headers.get("x-internal-token").map(String::as_str);
        if let Err(auth_err) = router.authenticate(bearer, None, api_key, internal, None, 0) {
            let err = orion_contracts::DomainError::from(auth_err);
            let status = err.kind().http_status();
            crate::request_hooks::emit_pre_dispatch_rejection(
                targets.hooks.as_ref(),
                Some(req_id),
                status,
                &err,
            );
            write_correlated_error(
                stream,
                status,
                &err,
                req_id,
                log_capture.as_ref(),
                started,
                targets,
                &request.headers,
                ResponseBodyMode::for_method(&request.method),
            )
            .await;
            return true;
        }
    }
    let last_event_id = request.headers.get("last-event-id").map(String::as_str);
    match hub.subscribe(path_only, last_event_id) {
        Ok(sub) => {
            let ts_ms = unix_ms_u64();
            let corr = correlation_headers(req_id, ts_ms);
            let span_capture = targets.policies.span_exporter.as_ref().map(|rt| {
                crate::server_span::ServerSpanCapture::capture(request, &targets.mux, rt.clone())
            });
            if let (Some(captured), Some(span)) = (&mut log_capture, &span_capture) {
                captured.span_id = crate::access_log::hex_bytes(&span.context().span_id);
                if captured.trace_id.is_empty() {
                    captured.trace_id = crate::access_log::hex_bytes(&span.context().trace_id);
                }
            }
            let written = crate::sse_stream::serve_sse_stream(
                stream,
                sub,
                &corr,
                targets.transport_security,
                targets.policies.timeouts,
                targets.policies.security_headers_for(if matches!(targets.transport_security, crate::http_version::TransportSecurity::Tls) { orion_security::TransportPosture::Tls } else { orion_security::TransportPosture::Plain }),
                targets.cancellation.clone(),
            )
            .await
            .unwrap_or(0);
            if let Some(runtime) = &targets.policies.access_log {
                runtime.emit_captured(log_capture.as_ref(), 200, elapsed_ms(started), written, None);
            }
            if let Some(span) = &span_capture {
                span.finish(200);
            }
            true
        }
        Err(rej) => {
            crate::request_hooks::emit_pre_dispatch_rejection(
                targets.hooks.as_ref(),
                Some(req_id),
                rej.status,
                &rej.error,
            );
            write_correlated_error(
                stream,
                rej.status,
                &rej.error,
                req_id,
                log_capture.as_ref(),
                started,
                targets,
                &request.headers,
                ResponseBodyMode::for_method(&request.method),
            )
            .await;
            true
        }
    }
}

#[expect(clippy::too_many_arguments, reason = "admission context mirrors caller state")]
async fn admit_and_sanitize<S>(
    stream: &mut S, request: &mut HttpRequest, req_id: &str, log_capture: Option<&LogCapture>,
    started: std::time::Instant, peer: SocketAddr, targets: &ConnectionTargets, version: ResponseVersion,
) -> Result<Option<crate::admission::RequestGuard>, ()>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    let guard = match targets
        .admission
        .as_ref()
        .map(crate::admission::ConnectionAdmission::start_request)
    {
        Some(Ok(guard)) => Some(guard),
        Some(Err(err)) => {
            let status = err.kind().http_status();
            crate::request_hooks::emit_pre_dispatch_rejection(
                targets.hooks.as_ref(),
                Some(req_id),
                status,
                &err,
            );
            reject_observed_with_security_mode(
                stream,
                targets.policies.access_log.as_ref(),
                log_capture,
                started,
                status,
                &err,
                targets.transport_security,
                ResponseBodyMode::for_method(&request.method),
                version,
                targets.policies.telemetry_gate,
            )
            .await;
            return Err(());
        }
        None => None,
    };
    if let Err(error) = sanitize_inbound(request, peer, &targets.policies) {
        let status = error.kind().http_status();
        crate::request_hooks::emit_pre_dispatch_rejection(
            targets.hooks.as_ref(),
            Some(req_id),
            status,
            &error,
        );
        reject_observed_with_security_mode(
            stream,
            targets.policies.access_log.as_ref(),
            log_capture,
            started,
            status,
            &error,
            targets.transport_security,
            ResponseBodyMode::for_method(&request.method),
            version,
            targets.policies.telemetry_gate,
        )
        .await;
        drop(guard);
        return Err(());
    }
    Ok(guard)
}

/// Applies the opt-in persistent connection lifetime cap to a request's disposition.
#[cfg(test)]
pub(crate) fn apply_connection_lifetime(
    requested: ConnectionDisposition,
    elapsed: std::time::Duration,
    lifetime: crate::server_config::ConnectionLifetime,
) -> ConnectionDisposition {
    if lifetime.is_expired(elapsed) {
        ConnectionDisposition::Close
    } else {
        requested
    }
}

/// Per-connection loop state reused across sequential requests.
struct ConnectionLoopState {
    keepalive_buffer: HttpKeepAliveBuffer, header_timer: HeaderTimer, head_scratch: String,
    connection_started: std::time::Instant, conn_seed: u64,
}


async fn run_one_http_request<S>(
    stream: &mut S,
    peer: SocketAddr,
    targets: &ConnectionTargets,
    version: crate::HttpTransportVersion,
    state: &mut ConnectionLoopState,
    request_count: usize,
) -> ConnectionDisposition
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
{
    let started = std::time::Instant::now();
    let slot = if request_count == 0 { RequestSlot::Initial } else { RequestSlot::Subsequent };
    let factory = std::sync::Arc::clone(&targets.factory);
    let options = ReadOptions {
        timeouts: targets.policies.timeouts,
        slot,
        limits: targets.policies.http_limits,
        continue_mode: crate::server_config::ContinueMode::Enabled,
        request_decoders: targets.policies.request_decoders.clone(),
    };
    let read_outcome = read_request_buffered_with_continue(
        stream,
        &mut state.keepalive_buffer,
        |path| factory().effective_max_body_bytes(path),
        options,
        Some(&mut state.header_timer),
    )
    .await;
    let mut request = match read_outcome {
        Ok(ReadRequestOutcome::Request(req)) => req,
        Ok(ReadRequestOutcome::Eof) => return ConnectionDisposition::Close,
        Err(err) => {
            let status = err.kind().http_status();
            crate::request_hooks::emit_pre_dispatch_rejection(targets.hooks.as_ref(), None, status, &err);
            let version = rejection_version_for(&state.keepalive_buffer, &err);
            reject_observed_with_version(stream, targets.policies.access_log.as_ref(), None, started, status, &err, targets.transport_security, version, targets.policies.telemetry_gate).await;
            return ConnectionDisposition::Close;
        }
    };
    request.is_http2 = version == crate::HttpTransportVersion::Http2;
    let response_version = state.keepalive_buffer.last_http10();
    let log_capture = targets
        .policies
        .access_log
        .as_ref()
        .map(|_| capture_log_fields(&request));

    if let Some(disp) = helpers_impl::maybe_reject_closing_503(stream, targets, log_capture.as_ref(), started, response_version).await { return disp; }

    if let Some(disposition) =
        crate::http_probe::try_handle_fast_exchange(stream, &request, targets, request_count, log_capture.as_ref(), started, state.connection_started, state.conn_seed, response_version, &mut state.head_scratch).await
    {
        return disposition;
    }

    let req_id = crate::request_id::normalize_request_id_with_policy(&mut request, &targets.policies);
    let Ok(request_guard) = admit_and_sanitize(stream, &mut request, &req_id, log_capture.as_ref(), started, peer, targets, state.keepalive_buffer.last_http10()).await else {
        return ConnectionDisposition::Close;
    };

    #[cfg(feature = "wss")]
    if matches!(try_handle_live_wss(stream, &request, &req_id, log_capture.as_ref(), started, targets).await, LiveProtocol::Handled) {
        drop(request_guard);
        return ConnectionDisposition::Close;
    }

    #[cfg(feature = "rest-formats")]
    if try_handle_live_sse(stream, &request, &req_id, log_capture.clone(), started, targets).await {
        drop(request_guard);
        return ConnectionDisposition::Close;
    }

    let requested = if response_version == ResponseVersion::Http10 { ConnectionDisposition::Close } else { compute_disposition(&request, request_count, &targets.cancellation, targets.policies.http_limits.max_keepalive_requests) };
    let requested = if targets.policies.connection_lifetime.is_expired_for(state.connection_started.elapsed(), state.conn_seed) {
        ConnectionDisposition::Close
    } else {
        requested
    };
    if let Some(actual) = crate::http_stream::try_handle_streaming_http(
        stream, &request, peer, targets, requested, response_version, &req_id, log_capture.as_ref(), started,
    ).await {
        drop(request_guard);
        return actual;
    }
    let actual = Box::pin(finish_connection(stream, targets.clone(), req_id, request, peer, requested, response_version, log_capture, &mut state.head_scratch)).await;
    helpers_impl::trim_head_scratch(&mut state.head_scratch);
    drop(request_guard);
    actual
}

/// Runs the bounded sequential HTTP/1.1 loop over one accepted stream.
pub(crate) async fn handle_connection_loop<S>(
    mut stream: S,
    peer: SocketAddr,
    targets: ConnectionTargets,
    version: crate::HttpTransportVersion,
    conn_guard: Option<ConnectionGuard>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
{
    let _count_guard = crate::http_metrics::ConnectionCountGuard::new();
    let socket_guard = conn_guard;
    let mut state = ConnectionLoopState {
        keepalive_buffer: HttpKeepAliveBuffer::new(), header_timer: HeaderTimer::new(), head_scratch: String::new(),
        connection_started: std::time::Instant::now(), conn_seed: crate::connection_lifetime::next_connection_seed(),
    };
    for request_count in 0..targets.policies.http_limits.max_keepalive_requests {
        if Box::pin(run_one_http_request(&mut stream, peer, &targets, version, &mut state, request_count)).await == ConnectionDisposition::Close { break; }
        helpers_impl::maybe_yield_keepalive(request_count).await;
    }
    drop(socket_guard);
}
