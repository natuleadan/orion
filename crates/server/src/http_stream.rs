//! `O(1)` HTTP/1.1 chunked response streaming with per-chunk write timeouts and `MaxResponseBytes`.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use orion_contracts::{
    BoundedChunkSink, BoxFuture, CallContext, CorrelationId, DomainError, ErrorKind,
    OperationCall, ProjectionRole, ReadConsistency, ResponseChunkSink, StreamedOperationHead,
    TenantScope, Uuid,
};
use std::io::IoSlice;
use tokio::io::{AsyncWrite, AsyncWriteExt};

use crate::access_log::{LogCapture, elapsed_ms, hex_bytes, unix_ms_u64};
use crate::http_dispatch::{
    correlation_headers, error_body_correlated, parse_traceparent,
};
use crate::http_io::{
    ConnectionDisposition, ResponseBodyMode, ResponseVersion, WRITE_CHUNK_SIZE,
    format_response_head_styled_omitting,
};
use crate::http_metrics::{InFlightGuard, record_slow_drain_close, record_route_status};
use crate::http_server::HttpRequest;
use crate::http_targets::ConnectionTargets;
use crate::http_version::TransportSecurity;
use crate::server_config::{HeaderCasePolicy, ServerTimeouts};
use crate::server_span::{ServerSpanCapture, route_template, static_method};


/// Writes the hexadecimal chunk size and CRLF into a stack buffer, returning its length.
fn write_chunk_prefix(out: &mut [u8; 20], len: usize) -> usize {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut digits = [0_u8; 16];
    let mut n = len;
    let mut count = 0_usize;
    if n == 0 {
        digits[0] = b'0';
        count = 1;
    } else {
        while n > 0 {
            digits[count] = HEX[n & 0xf];
            n >>= 4;
            count += 1;
        }
    }
    let mut pos = 0_usize;
    while count > 0 {
        count -= 1;
        out[pos] = digits[count];
        pos += 1;
    }
    out[pos] = b'\r';
    out[pos + 1] = b'\n';
    pos + 2
}

struct ChunkedSocketSink<'a, S> {
    stream: &'a mut S,
    security: TransportSecurity,
    timeouts: ServerTimeouts,
    disposition: ConnectionDisposition,
    req_id: String,
    ts_ms: u64,
    head: Option<StreamedOperationHead>,
    head_sent: Arc<AtomicBool>,
    finished: bool,
    declared_trailers: std::collections::BTreeSet<String>,
    pending_trailers: Option<BTreeMap<String, String>>,
    body_mode: ResponseBodyMode,
    version: ResponseVersion,
    header_case: HeaderCasePolicy,
    started: std::time::Instant,
    response_time_mode: orion_contracts::ResponseTimeHeaderMode,
    security_headers: std::sync::Arc<[(String, String)]>,
    writer: crate::route_policies::WriterPolicy,
}

impl<'a, S: AsyncWrite + Unpin + Send> ChunkedSocketSink<'a, S> {
    #[expect(clippy::too_many_arguments, reason = "socket sink wiring mirrors the streaming response state")]
    fn new(
        stream: &'a mut S,
        security: TransportSecurity,
        timeouts: ServerTimeouts,
        disposition: ConnectionDisposition,
        req_id: &str,
        ts_ms: u64,
        head_sent: Arc<AtomicBool>,
        body_mode: ResponseBodyMode,
        version: ResponseVersion,
        header_case: HeaderCasePolicy,
        started: std::time::Instant,
        response_time_mode: orion_contracts::ResponseTimeHeaderMode,
        security_headers: std::sync::Arc<[(String, String)]>,
        writer: crate::route_policies::WriterPolicy,
    ) -> Self {
        Self {
            stream,
            security,
            timeouts,
            disposition,
            req_id: String::from(req_id),
            ts_ms,
            head: None,
            head_sent,
            finished: false,
            declared_trailers: std::collections::BTreeSet::new(),
            pending_trailers: None,
            body_mode,
            version,
            header_case,
            started,
            response_time_mode,
            security_headers,
            writer,
        }
    }

    async fn emit_head(&mut self, content_len: Option<usize>) -> Result<(), DomainError> {
        let mut head = self.head.take().unwrap_or(StreamedOperationHead {
            status: 200,
            metadata: BTreeMap::new(),
        });
        for (k, v) in correlation_headers(&self.req_id, self.ts_ms) {
            head.metadata.entry(k).or_insert(v);
        }
        if let Some((name, value)) = crate::http_dispatch::response_time_header(self.response_time_mode, self.started) {
            crate::http_dispatch::join_list_header(&mut head.metadata, name, &value);
        }
        for (name, value) in self.security_headers.iter() {
            head.metadata.entry(name.clone()).or_insert_with(|| value.clone());
        }
        if let Some(server) = &self.writer.server_header {
            head.metadata.entry(String::from("server")).or_insert_with(|| server.clone());
        }
        let mut raw = String::new();
        let omit_mask = u8::from(self.writer.no_default_date) | (u8::from(self.writer.no_default_content_type) << 1);
        format_response_head_styled_omitting(&mut raw, head.status, content_len, &head.metadata, self.security, self.disposition, self.version, self.header_case, self.body_mode, omit_mask, if self.writer.suppress_default_security_headers { crate::http_io::write::SecurityHeaderDefaults::Suppressed } else { crate::http_io::write::SecurityHeaderDefaults::Enabled });
        let budget = Duration::from_millis(self.timeouts.write_chunk_ms.max(1));
        tokio::time::timeout(budget, self.stream.write_all(raw.as_bytes()))
            .await
            .map_err(|_e| DomainError::new(ErrorKind::Timeout, "HTTP_WRITE_TIMEOUT", "write head timeout"))?
            .map_err(|_e| DomainError::new(ErrorKind::Unavailable, "HTTP_WRITE_FAILED", "write head failed"))?;
        self.head_sent.store(true, Ordering::Release);
        Ok(())
    }
}

impl<S: AsyncWrite + Unpin + Send> ResponseChunkSink for ChunkedSocketSink<'_, S> {
    fn begin(&mut self, head: StreamedOperationHead) -> BoxFuture<'_, Result<(), DomainError>> {
        let declared = crate::http_stream_trailers::parse_declared_trailers(&head.metadata, 32);
        match declared {
            Ok(allowed) => {
                self.declared_trailers = allowed;
                self.head = Some(head);
                Box::pin(async { Ok(()) })
            }
            Err(err) => Box::pin(async move { Err(err) }),
        }
    }

    fn write_trailers(
        &mut self,
        trailers: BTreeMap<String, String>,
    ) -> BoxFuture<'_, Result<(), DomainError>> {
        let check = crate::http_stream_trailers::format_chunked_trailers(
            &self.declared_trailers,
            &trailers,
            32,
            8 * 1024,
        );
        match check {
            Ok(_) => {
                self.pending_trailers = Some(trailers);
                Box::pin(async { Ok(()) })
            }
            Err(err) => Box::pin(async move { Err(err) }),
        }
    }

    fn write_chunk<'a>(&'a mut self, chunk: &'a [u8]) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move {
            if matches!(self.body_mode, ResponseBodyMode::HeadOnly) {
                if !self.head_sent.load(Ordering::Acquire) {
                    self.emit_head(None).await?;
                }
                return Ok(());
            }
            if chunk.is_empty() {
                return Ok(());
            }
            if !self.head_sent.load(Ordering::Acquire) {
                self.emit_head(None).await?;
            }
            let budget = Duration::from_millis(self.timeouts.write_chunk_ms.max(1));
            for piece in chunk.chunks(WRITE_CHUNK_SIZE) {
                if matches!(self.version, ResponseVersion::Http10) {
                    // HTTP/1.0 has no chunked framing: close-delimited raw body.
                    tokio::time::timeout(budget, self.stream.write_all(piece))
                        .await
                        .map_err(|_e| DomainError::new(ErrorKind::Timeout, "HTTP_WRITE_TIMEOUT", "write chunk timeout"))?
                        .map_err(|_e| DomainError::new(ErrorKind::Unavailable, "HTTP_WRITE_FAILED", "write chunk failed"))?;
                    tokio::time::timeout(budget, self.stream.flush())
                        .await
                        .map_err(|_e| DomainError::new(ErrorKind::Timeout, "HTTP_WRITE_TIMEOUT", "flush chunk timeout"))?
                        .map_err(|_e| DomainError::new(ErrorKind::Unavailable, "HTTP_WRITE_FAILED", "flush chunk failed"))?;
                    continue;
                }
                let mut prefix = [0_u8; 20];
                let prefix_len = write_chunk_prefix(&mut prefix, piece.len());
                let prefix_bytes = &prefix[..prefix_len];
                let slices = [IoSlice::new(prefix_bytes), IoSlice::new(piece), IoSlice::new(b"\r\n")];
                let total = prefix_bytes.len() + piece.len() + 2;
                let mut owned_slices = slices;
                let write_all = async {
                    let mut slices_ref: &mut [IoSlice<'_>] = &mut owned_slices;
                    let mut written = 0_usize;
                    while written < total {
                        let n = self.stream.write_vectored(slices_ref).await
                            .map_err(|_e| DomainError::new(ErrorKind::Unavailable, "HTTP_WRITE_FAILED", "write chunk failed"))?;
                        if n == 0 || n > total - written {
                            return Err(DomainError::new(ErrorKind::Unavailable, "HTTP_WRITE_FAILED", "write chunk failed"));
                        }
                        written += n;
                        IoSlice::advance_slices(&mut slices_ref, n);
                    }
                    Ok::<(), DomainError>(())
                };
                tokio::time::timeout(budget, write_all)
                    .await
                    .map_err(|_e| DomainError::new(ErrorKind::Timeout, "HTTP_WRITE_TIMEOUT", "write chunk timeout"))??;
                tokio::time::timeout(budget, self.stream.flush())
                    .await
                    .map_err(|_e| DomainError::new(ErrorKind::Timeout, "HTTP_WRITE_TIMEOUT", "flush chunk timeout"))?
                    .map_err(|_e| DomainError::new(ErrorKind::Unavailable, "HTTP_WRITE_FAILED", "flush chunk failed"))?;
            }
            Ok(())
        })
    }

    fn finish(&mut self) -> BoxFuture<'_, Result<(), DomainError>> {
        Box::pin(async move {
            if self.finished {
                return Ok(());
            }
            self.finished = true;
            let budget = Duration::from_millis(self.timeouts.write_chunk_ms.max(1));
            let head_only = matches!(self.body_mode, ResponseBodyMode::HeadOnly);
            if self.head_sent.load(Ordering::Acquire) {
                if !head_only && matches!(self.version, ResponseVersion::Http11) {
                    let wire = match self.pending_trailers.take() {
                        Some(trailers) => crate::http_stream_trailers::format_chunked_trailers(
                            &self.declared_trailers,
                            &trailers,
                            32,
                            8 * 1024,
                        )?,
                        None => b"0\r\n\r\n".to_vec(),
                    };
                    tokio::time::timeout(budget, self.stream.write_all(&wire))
                        .await
                        .map_err(|_e| DomainError::new(ErrorKind::Timeout, "HTTP_WRITE_TIMEOUT", "write terminator timeout"))?
                        .map_err(|_e| DomainError::new(ErrorKind::Unavailable, "HTTP_WRITE_FAILED", "write terminator failed"))?;
                }
            } else if head_only {
                self.emit_head(None).await?;
            } else {
                self.emit_head(Some(0)).await?;
            }
            match self.disposition {
                ConnectionDisposition::KeepAlive => {
                    tokio::time::timeout(budget, self.stream.flush())
                        .await
                        .map_err(|_e| DomainError::new(ErrorKind::Timeout, "HTTP_WRITE_TIMEOUT", "flush stream timeout"))?
                        .map_err(|_e| DomainError::new(ErrorKind::Unavailable, "HTTP_WRITE_FAILED", "flush stream failed"))?;
                }
                ConnectionDisposition::Close => {
                    tokio::time::timeout(budget, self.stream.shutdown())
                        .await
                        .map_err(|_e| DomainError::new(ErrorKind::Timeout, "HTTP_WRITE_TIMEOUT", "shutdown stream timeout"))?
                        .map_err(|_e| DomainError::new(ErrorKind::Unavailable, "HTTP_WRITE_FAILED", "shutdown stream failed"))?;
                }
            }
            Ok(())
        })
    }
}

enum StreamFailureStage {
    BeforeHead,
    AfterHead(u64),
}

#[expect(clippy::too_many_arguments, reason = "streaming failure path carries error, stage and logging context")]
async fn handle_streaming_failure<S: AsyncWrite + Unpin>(
    stream: &mut S,
    error: &DomainError,
    stage: StreamFailureStage,
    req_id: &str,
    log_capture: Option<&LogCapture>,
    started: Instant,
    targets: &ConnectionTargets,
    body_mode: ResponseBodyMode,
    version: ResponseVersion,
) {
    let status = error.kind().http_status();
    let ts_ms = unix_ms_u64();
    targets.policies.record_http_outcome(status, started);
    match stage {
        StreamFailureStage::AfterHead(bytes_written) => {
            if error.kind() == ErrorKind::Timeout && error.code() == "HTTP_WRITE_TIMEOUT" {
                record_slow_drain_close();
            }
            if let Some(runtime) = &targets.policies.access_log {
                runtime.emit_captured(log_capture, status, elapsed_ms(started), bytes_written, Some(error.code()));
            }
            let shutdown_budget = Duration::from_millis(targets.policies.timeouts.write_chunk_ms.max(1));
            let _ = tokio::time::timeout(shutdown_budget, stream.shutdown()).await;
        }
        StreamFailureStage::BeforeHead => {
            let body = error_body_correlated(error, req_id, ts_ms);
            let mut headers = correlation_headers(req_id, ts_ms);
            headers.insert(String::from("content-type"), String::from("application/problem+json"));
            if let Some((name, value)) = crate::http_dispatch::response_time_header(targets.policies.response_time_header_mode, started) {
                crate::http_dispatch::join_list_header(&mut headers, name, &value);
            }
            let mut options = crate::http_io::ResponseWriteOptions::http11(
                targets.transport_security,
                targets.policies.timeouts,
                ConnectionDisposition::Close,
            )
            .with_body_mode(body_mode);
            options.version = version;
            options.header_case = targets.policies.header_case;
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
    }
}

/// Attempts to handle `request` through the configured `StreamingOperationInvoker` in `O(1)` memory.
#[expect(clippy::too_many_arguments, reason = "internal streaming dispatch bridges http_conn state")]
#[expect(clippy::too_many_lines, reason = "streaming dispatch wires sink, timeout and failure stages")]
pub(crate) async fn try_handle_streaming_http<S>(
    stream: &mut S,
    request: &HttpRequest,
    _peer: SocketAddr,
    targets: &ConnectionTargets,
    requested: ConnectionDisposition,
    version: ResponseVersion,
    req_id: &str,
    log_capture: Option<&LogCapture>,
    started: Instant,
) -> Option<ConnectionDisposition>
where
    S: AsyncWrite + Unpin + Send,
{
    let streaming = targets.policies.streaming_invoker.as_ref()?;
    let path_only = request.path.split_once('?').map_or(request.path.as_str(), |(p, _)| p);
    if path_only.starts_with("/_") || path_only == "/metrics" || targets.mux.route_http(&request.method, path_only, None).is_some() {
        return None;
    }
    let _in_flight = InFlightGuard::new(targets.policies.telemetry_gate);
    let span = targets
        .policies
        .span_exporter
        .as_ref()
        .map(|runtime| ServerSpanCapture::capture(request, &targets.mux, runtime.clone()));
    let mut enriched_log = log_capture.cloned();
    if let (Some(captured), Some(span_ref)) = (&mut enriched_log, &span) {
        captured.span_id = hex_bytes(&span_ref.context().span_id);
        if captured.trace_id.is_empty() {
            captured.trace_id = hex_bytes(&span_ref.context().trace_id);
        }
    }
    let trace_id = parse_traceparent(request.headers.get("traceparent").map(String::as_str))
        .unwrap_or_else(|| Uuid::from_bytes([0; 16]));
    let mut ctx = CallContext::new(
        TenantScope::Global,
        CorrelationId::new(trace_id),
        targets.cancellation.child(),
        ReadConsistency::Primary,
        ProjectionRole::Public,
    );
    if let Some(creds) = &targets.peer_credentials {
        ctx = ctx.with_peer_credentials(*creds);
    }
    ctx = crate::state::attach_dispatch_extensions(ctx, crate::state::DispatchExtensions { app_state: targets.policies.app_state.clone(), namespaced_state: targets.policies.namespaced_state.clone(), json_codec: targets.policies.json_codec.clone(), max_ranges: targets.policies.max_ranges, default_layout: targets.policies.default_layout.clone(), #[cfg(feature = "resilience")] durable_scope: None }, targets.policies.timeouts.request_ms);
    let call = OperationCall {
        operation: format!("{} {}", request.method, request.path),
        payload: request.body.clone(),
        metadata: crate::server_span::ambient_trace_metadata(&request.headers),
    };
    let max_bytes = (targets.factory)().effective_max_response_bytes();
    let ts_ms = unix_ms_u64();
    let head_sent = Arc::new(AtomicBool::new(false));
    let mut socket_sink = ChunkedSocketSink::new(
        stream,
        targets.transport_security,
        targets.policies.timeouts,
        requested,
        req_id,
        ts_ms,
        Arc::clone(&head_sent),
        ResponseBodyMode::for_method(&request.method),
        version,
        targets.policies.header_case,
        started,
        targets.policies.response_time_header_mode,
        if matches!(targets.transport_security, TransportSecurity::Tls) { std::sync::Arc::clone(&targets.policies.security_headers_tls) } else { std::sync::Arc::clone(&targets.policies.security_headers_plain) },
        targets.policies.writer.clone(),
    );
    let mut bounded = BoundedChunkSink::new(&mut socket_sink, max_bytes);
    let req_budget = Duration::from_millis(targets.policies.timeouts.request_ms.max(1));
    let outcome = tokio::time::timeout(req_budget, streaming.0.invoke_stream(&ctx, call, &mut bounded)).await;
    match outcome {
        Ok(Ok(head)) => {
            let status = head.status;
            if !bounded.has_begun() {
                let _ = bounded.begin(head).await;
            }
            let finish_res = bounded.finish().await;
            let bytes = bounded.bytes_written();
            let err_code = finish_res.as_ref().err().map(|e| e.code().to_owned());
            let final_status = finish_res.as_ref().map_or_else(|e| e.kind().http_status(), |()| status);
            targets.policies.record_http_outcome(final_status, started);
            if let Some(runtime) = &targets.policies.access_log {
                runtime.emit_captured(enriched_log.as_ref(), final_status, elapsed_ms(started), bytes, err_code.as_deref());
            }
            if let Some(span_ref) = span {
                span_ref.finish(final_status);
            }
            if let Some(tpl) = targets.policies.metrics_opt_ins.status.then(|| route_template(&targets.mux, &request.method, &request.path)).flatten() {
                record_route_status(tpl, static_method(&request.method), final_status);
            }
            Some(if err_code.is_none() { requested } else { ConnectionDisposition::Close })
        }
        Ok(Err(error)) => {
            let stage = if head_sent.load(Ordering::Acquire) {
                StreamFailureStage::AfterHead(bounded.bytes_written())
            } else {
                StreamFailureStage::BeforeHead
            };
            handle_streaming_failure(stream, &error, stage, req_id, enriched_log.as_ref(), started, targets, ResponseBodyMode::for_method(&request.method), version).await;
            if let Some(span_ref) = span {
                span_ref.finish(error.kind().http_status());
            }
            Some(ConnectionDisposition::Close)
        }
        Err(_) => {
            let err = DomainError::new(ErrorKind::Timeout, "HTTP_REQUEST_TIMEOUT", "streaming request timed out");
            let stage = if head_sent.load(Ordering::Acquire) {
                StreamFailureStage::AfterHead(bounded.bytes_written())
            } else {
                StreamFailureStage::BeforeHead
            };
            handle_streaming_failure(stream, &err, stage, req_id, enriched_log.as_ref(), started, targets, ResponseBodyMode::for_method(&request.method), version).await;
            if let Some(span_ref) = span {
                span_ref.finish(504);
            }
            Some(ConnectionDisposition::Close)
        }
    }
}

#[cfg(test)]
#[path = "http_stream_tests.rs"]
mod hex_tests;
