//! Connection finishing: outcome recording and response writing after dispatch.

use std::net::SocketAddr;
use std::sync::Arc;

use super::{correlation_headers, dispatch_isolated, error_body_correlated};
use crate::access_log::elapsed_ms;
use crate::http_io::{ConnectionDisposition, ResponseBodyMode, ResponseVersion, ResponseWriteOptions};
use crate::http_server::HttpRequest;
use crate::http_targets::ConnectionTargets;
use crate::server_span::ServerSpanCapture;
use tokio::io::AsyncWriteExt as _;

/// Whether finishing the connection wrote the response successfully.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WriteOutcome {
    /// The response reached the peer.
    Completed,
    /// The write failed (recorded as client-closed, 499).
    Failed,
}

/// How route status/duration metrics are recorded for a finished exchange.
#[derive(Debug, Clone, Copy)]
struct RouteMetrics {
    template: Option<&'static str>,
    method: &'static str,
    record_status: bool,
    record_duration: bool,
    path_has_template: bool,
    gate: crate::route_policies::TelemetryGate,
}

pub(super) fn recorded_status(status: u16, outcome: WriteOutcome) -> u16 {
    match outcome {
        WriteOutcome::Failed => 499,
        WriteOutcome::Completed => status,
    }
}

/// Per-exchange logging and span emitters captured before dispatch.
struct ExchangeLogging {
    access_log: Option<crate::access_log::AccessLogRuntime>,
    log_capture: Option<crate::access_log::LogCapture>,
    span_capture: Option<ServerSpanCapture>,
}

impl ExchangeLogging {
    /// Records a completed exchange in the access log and span exporter.
    fn record(&self, recorded: u16, started: std::time::Instant, response_bytes: u64, error_code: Option<&str>) {
        if let Some(runtime) = &self.access_log {
            runtime.emit_captured(self.log_capture.as_ref(), recorded, elapsed_ms(started), response_bytes, error_code);
        }
        if let Some(capture) = &self.span_capture {
            capture.finish(recorded);
        }
    }
}

fn record_route_outcome(metrics: RouteMetrics, status: u16, recorded: u16, started: std::time::Instant) {
    if let Some(template) = metrics.template {
        if metrics.record_status { crate::http_metrics::record_route_status(template, metrics.method, recorded); }
        if metrics.record_duration { crate::http_metrics::record_route_duration(template, metrics.method, elapsed_ms(started)); }
    } else if status == 404 && !metrics.path_has_template && metrics.gate.is_on() {
        orion_contracts::record_unmatched();
    }
}

#[expect(clippy::too_many_arguments, reason = "finish carries targets, log capture and head scratch across dispatch")]
#[expect(clippy::too_many_lines, reason = "finish_connection wires dispatch, logging and both finish branches")]
pub(crate) async fn finish_connection<S>(
    stream: &mut S,
    targets: ConnectionTargets,
    request_id: String,
    request: HttpRequest,
    peer: SocketAddr,
    requested: ConnectionDisposition,
    response_version: ResponseVersion,
    mut log_capture: Option<crate::access_log::LogCapture>,
    head_scratch: &mut String,
) -> ConnectionDisposition
where
    S: tokio::io::AsyncWrite + Unpin,
{
    let transport_security = targets.transport_security;
    let timeouts = targets.policies.timeouts;
    let ts_ms = crate::access_log::unix_ms_u64();
    let started = std::time::Instant::now();
    let _in_flight = crate::http_metrics::InFlightGuard::new(targets.policies.telemetry_gate);
    let access_log = targets.policies.access_log.clone();
    if let Some(captured) = &mut log_capture { request_id.clone_into(&mut captured.request_id); }
    let span_capture = targets.policies.span_exporter.as_ref().map(|runtime| ServerSpanCapture::capture(&request, &targets.mux, runtime.clone()));
    if let (Some(captured), Some(span)) = (&mut log_capture, &span_capture) {
        captured.span_id = crate::access_log::hex_bytes(&span.context().span_id);
        if captured.trace_id.is_empty() { captured.trace_id = crate::access_log::hex_bytes(&span.context().trace_id); }
    }
    let record_status = targets.policies.metrics_opt_ins.status;
    let record_duration = targets.policies.metrics_opt_ins.duration;
    let route_template = if record_status || record_duration { crate::server_span::route_template(&targets.mux, &request.method, &request.path) } else { None };
    let compression_policies = targets.policies.response_compression.then(|| targets.policies.clone());
    let accept_encoding = request.headers.get("accept-encoding").cloned();
    let request_cache_control = request.headers.get("cache-control").cloned();
    let request_range = request.headers.get("range").cloned();
    let challenge_mode = targets.policies.auth_challenge_mode;
    let response_time_mode = targets.policies.response_time_header_mode; let sec_headers = if matches!(transport_security, crate::http_version::TransportSecurity::Tls) { std::sync::Arc::clone(&targets.policies.security_headers_tls) } else { std::sync::Arc::clone(&targets.policies.security_headers_plain) };
    let challenge_realm = targets.policies.basic_realm.clone();
    let challenge_extras = targets.policies.auth_challenge_extras.clone();
    let early_hints: Vec<String> = targets.policies.early_hints.clone();
    let server_header = targets.policies.writer.server_header.clone();
    let presented_authorization = request.headers.get("authorization").cloned(); let presented_api_key = request.headers.get("x-api-key").cloned();
    let path_has_template = route_template.is_some() || targets.mux.has_route_template(&request.method, &request.path);
    let request_method = crate::server_span::static_method(&request.method);
    let subject_slot = access_log.as_ref().is_some_and(crate::access_log::AccessLogRuntime::includes_subject).then(|| Arc::new(std::sync::Mutex::new(None)));
    let query_credential_slot: Option<Arc<std::sync::atomic::AtomicBool>> = Some(Arc::new(std::sync::atomic::AtomicBool::new(false)));
    let graceful = targets.cancellation.clone();
    let body_mode = ResponseBodyMode::for_method(&request.method);
    let write_options = ResponseWriteOptions { suppress_default_security_headers: if targets.policies.writer.suppress_default_security_headers { crate::http_io::write::SecurityHeaderDefaults::Suppressed } else { crate::http_io::write::SecurityHeaderDefaults::Enabled },
        security: transport_security,
        timeouts,
        disposition: requested,
        version: response_version,
        header_case: targets.policies.header_case,
        body_mode,
        omit_date: targets.policies.writer.no_default_date,
        omit_default_content_type: targets.policies.writer.no_default_content_type,
    };
    if response_version == ResponseVersion::Http11 {
        let hints: Vec<&str> = early_hints.iter().map(String::as_str).filter(|v| !v.is_empty() && !v.bytes().any(|b| b < 0x20 || b == 0x7f)).collect();
        if !hints.is_empty() {
            let mut head = String::from("HTTP/1.1 103 Early Hints\r\nLink: ");
            head.push_str(&hints.join(", "));
            head.push_str("\r\n\r\n");
            let _ = tokio::time::timeout(std::time::Duration::from_millis(timeouts.write_chunk_ms.max(1)), stream.write_all(head.as_bytes())).await;
        }
    }
    let telemetry_gate = targets.policies.telemetry_gate;
    let response = Box::pin(dispatch_isolated(targets, request, peer, &request_id, subject_slot.clone(), query_credential_slot.clone())).await;
    if let (Some(captured), Some(slot)) = (&mut log_capture, &subject_slot) && let Ok(mut guard) = slot.lock() {
        captured.subject = guard.take();
    }
    let status = match &response {
        Ok((status, _, _)) => *status,
        Err(error) => error.kind().http_status(),
    };
    let logging = ExchangeLogging { access_log, log_capture, span_capture };
    let metrics = RouteMetrics { template: route_template, method: request_method, record_status, record_duration, path_has_template, gate: telemetry_gate };
    let mut write_failed = false;
    let mut actual = if graceful.is_cancelled() || response_version == ResponseVersion::Http10 {
        ConnectionDisposition::Close
    } else {
        requested
    };
    let mut outcome_error_code: Option<String> = None;
    let outcome_response_bytes: u64 = match response {
        Ok((status, body, mut extra)) => {
            if extra.keys().any(|k| k.eq_ignore_ascii_case(crate::respond::SILENT_CLOSE_KEY)) {
                logging.record(499, started, 0, None);
                record_route_outcome(metrics, status, 499, started);
                return ConnectionDisposition::Close;
            }
            if extra.keys().any(|k| k.eq_ignore_ascii_case(crate::respond::SEND_AND_CLOSE_KEY)) {
                extra.retain(|k, _v| !k.eq_ignore_ascii_case(crate::respond::SEND_AND_CLOSE_KEY));
                actual = ConnectionDisposition::Close;
            }
            if extra.contains_key("upgrade") && body.starts_with(b"HTTP/1.1 ") {
                let write_outcome = match stream.write_all(&body).await {
                    Ok(()) => WriteOutcome::Completed,
                    Err(_error) => WriteOutcome::Failed,
                };
                let recorded = recorded_status(status, write_outcome);
                logging.record(recorded, started, u64::try_from(body.len()).unwrap_or(u64::MAX), None);
                record_route_outcome(metrics, status, recorded, started);
                return ConnectionDisposition::Close;
            }
            if extra.iter().any(|(k, v)| {
                k.eq_ignore_ascii_case("connection")
                    && v.split(',').any(|t| t.trim().eq_ignore_ascii_case("close"))
            }) {
                actual = ConnectionDisposition::Close;
            }
            for (name, value) in correlation_headers(&request_id, ts_ms) {
                extra.entry(name).or_insert(value);
            }
            if let Some((name, value)) = crate::http_dispatch::response_time_header(response_time_mode, started) {
                crate::http_dispatch::join_list_header(&mut extra, name, &value);
            }
            if query_credential_slot.as_ref().is_some_and(|slot| slot.load(std::sync::atomic::Ordering::SeqCst)) {
                crate::http_dispatch::mark_cache_control_private(&mut extra);
            }
            for (name, value) in sec_headers.iter() {
                extra.entry(name.clone()).or_insert_with(|| value.clone());
            }
            if let Some(server) = &server_header {
                extra.entry(String::from("server")).or_insert_with(|| server.clone());
            }
            let route_hints = crate::http_dispatch::take_early_hints(&mut extra);
            let body = crate::http_server::maybe_compress_response(compression_policies.as_ref(), status, accept_encoding.as_deref(), request_cache_control.as_deref(), request_range.as_deref(), &mut extra, body);
            if response_version == ResponseVersion::Http11 && let Some(raw_hints) = route_hints {
                let hints: Vec<&str> = raw_hints.split('\n').filter(|hint| !hint.is_empty() && hint.bytes().all(|byte| byte >= 0x20 && byte != 0x7f)).collect();
                if !hints.is_empty() {
                    let mut head = String::from("HTTP/1.1 103 Early Hints\r\nLink: ");
                    head.push_str(&hints.join(", "));
                    head.push_str("\r\n\r\n");
                    let _ = tokio::time::timeout(std::time::Duration::from_millis(timeouts.write_chunk_ms.max(1)), stream.write_all(head.as_bytes())).await;
                }
            }
            let options = ResponseWriteOptions { disposition: actual, ..write_options };
            if crate::http_io::write_response_with_version_scratch(stream, status, &body, &extra, options, head_scratch).await.is_err() {
                actual = ConnectionDisposition::Close;
                write_failed = true;
            }
            u64::try_from(body.len()).unwrap_or(u64::MAX)
        }
        Err(err) => {
            outcome_error_code = Some(err.code().to_owned());
            let body = error_body_correlated(&err, &request_id, ts_ms);
            let mut headers = crate::http_dispatch::error_finish_headers(
                &request_id,
                ts_ms,
                err.kind().http_status(),
                challenge_mode,
                challenge_realm.as_deref(),
                &challenge_extras,
                presented_authorization.as_deref(),
                presented_api_key.as_deref(),
                response_time_mode,
                started,
                &sec_headers,
            );
            if let Some(server) = &server_header {
                headers.entry(String::from("server")).or_insert_with(|| server.clone());
            }
            if err.kind().http_status() >= 500 {
                actual = ConnectionDisposition::Close;
            }
            let options = ResponseWriteOptions { disposition: actual, ..write_options };
            if crate::http_io::write_response_with_version_scratch(stream, err.kind().http_status(), &body, &headers, options, head_scratch).await.is_err() {
                actual = ConnectionDisposition::Close;
                write_failed = true;
            }
            u64::try_from(body.len()).unwrap_or(u64::MAX)
        }
    };
    let recorded = recorded_status(status, if write_failed { WriteOutcome::Failed } else { WriteOutcome::Completed });
    logging.record(recorded, started, outcome_response_bytes, outcome_error_code.as_deref());
    record_route_outcome(metrics, status, recorded, started);
    actual
}
