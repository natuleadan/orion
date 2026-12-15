//! Connection finishing: outcome recording and response writing after dispatch.

use std::net::SocketAddr;
use std::sync::Arc;

use super::{correlation_headers, dispatch_isolated, error_body_correlated};
use crate::access_log::{capture_log_fields, elapsed_ms};
use tokio::io::AsyncWriteExt as _;
use crate::http_server::HttpRequest;
use crate::http_targets::ConnectionTargets;
use crate::server_span::ServerSpanCapture;

/// Whether finishing the connection wrote the response successfully.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WriteOutcome {
    /// The response reached the peer.
    Completed,
    /// The write failed (recorded as client-closed, 499).
    Failed,
}

pub(super) fn recorded_status(status: u16, outcome: WriteOutcome) -> u16 {
    match outcome {
        WriteOutcome::Failed => 499,
        WriteOutcome::Completed => status,
    }
}

pub(crate) async fn finish_connection<S>(
    stream: &mut S,
    targets: ConnectionTargets,
    request: HttpRequest,
    peer: SocketAddr,
    requested: crate::http_io::ConnectionDisposition,
) -> crate::http_io::ConnectionDisposition where
    S: tokio::io::AsyncWrite + Unpin,
{
    let transport_security = targets.transport_security;
    let timeouts = targets.policies.timeouts;
    let request_id = crate::request_hooks::request_id_from(&request);
    let ts_ms = crate::access_log::unix_ms_u64();
    let started = std::time::Instant::now();
    let _in_flight = crate::http_metrics::InFlightGuard::new();
    let access_log = targets.policies.access_log.clone();
    let mut log_capture = access_log.as_ref().map(|_| capture_log_fields(&request));
    let span_capture = targets.policies.span_exporter.as_ref().map(|runtime| ServerSpanCapture::capture(&request, &targets.mux, runtime.clone()));
    if let (Some(captured), Some(span)) = (&mut log_capture, &span_capture) {
        captured.span_id = crate::access_log::hex_bytes(&span.context().span_id);
        if captured.trace_id.is_empty() { captured.trace_id = crate::access_log::hex_bytes(&span.context().trace_id); }
    }
    let record_status = targets.policies.route_status_metrics; let record_duration = targets.policies.route_duration_metrics; let route_template = if record_status || record_duration { crate::server_span::route_template(&targets.mux, &request.method, &request.path) } else { None }; let compression_policies = targets.policies.response_compression.then(|| targets.policies.clone()); let accept_encoding = request.headers.get("accept-encoding").cloned();
    let path_has_template = route_template.is_some() || targets.mux.has_route_template(&request.method, &request.path); let request_method = crate::server_span::static_method(&request.method);
    let subject_slot = access_log.as_ref().is_some_and(crate::access_log::AccessLogRuntime::includes_subject).then(|| Arc::new(std::sync::Mutex::new(None)));
    let response = dispatch_isolated(targets, request, peer, &request_id, subject_slot.clone()).await;
    if let (Some(captured), Some(slot)) = (&mut log_capture, &subject_slot) && let Ok(mut guard) = slot.lock() {
        captured.subject = guard.take();
    }
    let status = match &response {
        Ok((status, _, _)) => *status,
        Err(error) => error.kind().http_status(),
    };
    let mut write_failed = false;
    let mut actual = requested;
    let outcome_response_bytes: u64; let mut outcome_error_code: Option<String> = None;
    match response {
        Ok((status, body, mut extra)) => {
            if extra.contains_key("upgrade") && body.starts_with(b"HTTP/1.1 ") {
                let write_outcome = match stream.write_all(&body).await {
                    Ok(()) => WriteOutcome::Completed,
                    Err(_error) => WriteOutcome::Failed,
                };
                let recorded = recorded_status(status, write_outcome);
                if let Some(runtime) = &access_log {
                    runtime.emit_captured(log_capture.as_ref(), recorded, elapsed_ms(started), u64::try_from(body.len()).unwrap_or(u64::MAX), None);
                }
                if let Some(capture) = &span_capture {
                    capture.finish(recorded);
                }
                if let Some(template) = route_template {
                    if record_status { crate::http_metrics::record_route_status(template, request_method, recorded); }
                    if record_duration { crate::http_metrics::record_route_duration(template, request_method, elapsed_ms(started)); }
                } else if status == 404 && !path_has_template {
                    orion_contracts::record_unmatched();
                }
                return crate::http_io::ConnectionDisposition::Close;
            }
            if extra.iter().any(|(k, v)| {
                k.eq_ignore_ascii_case("connection")
                    && v.split(',').any(|t| t.trim().eq_ignore_ascii_case("close"))
            }) {
                actual = crate::http_io::ConnectionDisposition::Close;
            }
            for (name, value) in correlation_headers(&request_id, ts_ms) {
                extra.entry(name).or_insert(value);
            }
            let body = crate::http_server::maybe_compress_response(compression_policies.as_ref(), status, accept_encoding.as_deref(), &mut extra, body);
            outcome_response_bytes = u64::try_from(body.len()).unwrap_or(u64::MAX);
            if crate::http_io::write_response_with_disposition(stream, status, &body, &extra, transport_security, timeouts, actual).await.is_err() {
                actual = crate::http_io::ConnectionDisposition::Close;
                write_failed = true;
            }
        }
        Err(err) => {
            outcome_error_code = Some(err.code().to_owned());
            let body = error_body_correlated(&err, &request_id, ts_ms); outcome_response_bytes = u64::try_from(body.len()).unwrap_or(u64::MAX);
            let mut headers = correlation_headers(&request_id, ts_ms);
            headers.insert(String::from("content-type"), String::from("application/problem+json"));
            if err.kind().http_status() >= 500 {
                actual = crate::http_io::ConnectionDisposition::Close;
            }
            if crate::http_io::write_response_with_disposition(stream, err.kind().http_status(), &body, &headers, transport_security, timeouts, actual).await.is_err() {
                actual = crate::http_io::ConnectionDisposition::Close;
                write_failed = true;
            }
        }
    }
    let recorded = recorded_status(status, if write_failed { WriteOutcome::Failed } else { WriteOutcome::Completed });
    if let Some(runtime) = &access_log {
        runtime.emit_captured(log_capture.as_ref(), recorded, elapsed_ms(started), outcome_response_bytes, outcome_error_code.as_deref());
    }
    if let Some(capture) = &span_capture {
        capture.finish(recorded);
    }
    if let Some(template) = route_template {
        if record_status { crate::http_metrics::record_route_status(template, request_method, recorded); }
        if record_duration { crate::http_metrics::record_route_duration(template, request_method, elapsed_ms(started)); }
    } else if status == 404 && !path_has_template {
        orion_contracts::record_unmatched();
    }
    actual
}
