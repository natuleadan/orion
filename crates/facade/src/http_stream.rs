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

use crate::access_log::{LogCapture, elapsed_ms, hex_bytes, record_http_outcome, unix_ms_u64};
use crate::http_dispatch::{
    correlation_headers, error_body_correlated, parse_traceparent,
};
use crate::http_io::{
    ConnectionDisposition, ResponseBodyMode, WRITE_CHUNK_SIZE, format_response_head_with_mode,
};
use crate::http_metrics::{InFlightGuard, record_slow_drain_close, record_route_status};
use crate::http_server::HttpRequest;
use crate::http_targets::ConnectionTargets;
use crate::http_version::TransportSecurity;
use crate::server_config::ServerTimeouts;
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
    body_mode: ResponseBodyMode,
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
            body_mode,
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
        let raw = format_response_head_with_mode(
            head.status,
            content_len,
            &head.metadata,
            self.security,
            self.disposition,
            self.body_mode,
        );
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
        self.head = Some(head);
        Box::pin(async { Ok(()) })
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
                if !head_only {
                    tokio::time::timeout(budget, self.stream.write_all(b"0\r\n\r\n"))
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
) {
    let status = error.kind().http_status();
    let ts_ms = unix_ms_u64();
    record_http_outcome(status, started);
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
            let options = crate::http_io::ResponseWriteOptions::http11(
                targets.transport_security,
                targets.policies.timeouts,
                ConnectionDisposition::Close,
            )
            .with_body_mode(body_mode);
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
    let _in_flight = InFlightGuard::new();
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
            record_http_outcome(final_status, started);
            if let Some(runtime) = &targets.policies.access_log {
                runtime.emit_captured(enriched_log.as_ref(), final_status, elapsed_ms(started), bytes, err_code.as_deref());
            }
            if let Some(span_ref) = span {
                span_ref.finish(final_status);
            }
            if let Some(tpl) = targets.policies.route_status_metrics.then(|| route_template(&targets.mux, &request.method, &request.path)).flatten() {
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
            handle_streaming_failure(stream, &error, stage, req_id, enriched_log.as_ref(), started, targets, ResponseBodyMode::for_method(&request.method)).await;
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
            handle_streaming_failure(stream, &err, stage, req_id, enriched_log.as_ref(), started, targets, ResponseBodyMode::for_method(&request.method)).await;
            if let Some(span_ref) = span {
                span_ref.finish(504);
            }
            Some(ConnectionDisposition::Close)
        }
    }
}

#[cfg(test)]
mod hex_tests {
    use super::write_chunk_prefix;

    #[test]
    fn head_only_streaming_suppresses_chunks_and_terminator() {
        use orion_contracts::{ResponseChunkSink, StreamedOperationHead};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime")
            .block_on(async {
                let (mut client, mut server) = tokio::io::duplex(2_048);
                let head_sent = Arc::new(AtomicBool::new(false));
                let mut sink = super::ChunkedSocketSink::new(
                    &mut server,
                    crate::http_version::TransportSecurity::Plain,
                    crate::server_config::ServerTimeouts::default(),
                    crate::http_io::ConnectionDisposition::Close,
                    "req",
                    0,
                    Arc::clone(&head_sent),
                    crate::http_io::ResponseBodyMode::HeadOnly,
                );
                sink.begin(StreamedOperationHead {
                    status: 200,
                    metadata: std::collections::BTreeMap::new(),
                })
                .await
                .expect("begin");
                sink.write_chunk(b"secret-bytes").await.expect("write chunk");
                sink.finish().await.expect("finish");
                drop(server);
                let mut wire = Vec::new();
                tokio::io::AsyncReadExt::read_to_end(&mut client, &mut wire)
                    .await
                    .expect("read wire");
                let text = String::from_utf8(wire).expect("utf8");
                assert!(text.starts_with("HTTP/1.1 200"), "status line: {text}");
                assert!(text.ends_with("\r\n\r\n"), "head only without terminator: {text}");
                assert!(!text.contains("secret-bytes"), "chunks suppressed: {text}");
                assert!(!text.contains("chunked"), "no chunked framing on HEAD: {text}");
                assert!(head_sent.load(Ordering::Acquire), "head marked sent");
            });
    }

    #[test]
    fn chunk_prefix_is_stack_formatted_lower_hex_with_crlf() {
        let mut out = [0_u8; 20];
        let n = write_chunk_prefix(&mut out, 0);
        assert_eq!(&out[..n], b"0\r\n", "zero chunk terminator");
        let n = write_chunk_prefix(&mut out, 16);
        assert_eq!(&out[..n], b"10\r\n", "lower-case hex size plus crlf");
        let n = write_chunk_prefix(&mut out, 0xabcd);
        assert_eq!(&out[..n], b"abcd\r\n", "multi-digit hex size");
        let n = write_chunk_prefix(&mut out, 1);
        assert_eq!(&out[..n], b"1\r\n", "single digit");
    }

    struct DummyInvoker;
    impl orion_contracts::OperationInvoker for DummyInvoker {
        fn invoke<'a>(
            &'a self,
            _ctx: &'a orion_contracts::CallContext,
            _call: orion_contracts::OperationCall,
        ) -> orion_contracts::BoxFuture<'a, Result<orion_contracts::OperationOutput, orion_contracts::DomainError>> {
            Box::pin(async { Ok(orion_contracts::OperationOutput { status: 200, payload: Vec::new(), metadata: std::collections::BTreeMap::new() }) })
        }
    }

    #[tokio::test]
    async fn streaming_timeout_after_head_counts_slow_drain_close() {
        use super::{handle_streaming_failure, StreamFailureStage};
        use crate::http_metrics::slow_drain_closes;
        use crate::http_targets::ConnectionTargets;
        use std::sync::Arc;
        let (mut client, mut server) = tokio::io::duplex(16);
        let targets = ConnectionTargets {
            mux: Arc::new(crate::mux::ProtocolMux::new()),
            invoker: Arc::new(DummyInvoker),
            factory: Arc::new(crate::pipeline::Pipeline::new),
            admission: None,
            policies: crate::route_policies::RoutePolicies::default(),
            cancellation: orion_contracts::CancellationToken::new(),
            hooks: None,
            transport_security: crate::http_version::TransportSecurity::Plain,
            peer_credentials: None,
        };
        let _ = &mut client;
        let error = orion_contracts::DomainError::new(
            orion_contracts::ErrorKind::Timeout,
            "HTTP_WRITE_TIMEOUT",
            "write chunk timeout",
        );
        let before = slow_drain_closes();
        handle_streaming_failure(
            &mut server,
            &error,
            StreamFailureStage::AfterHead(64),
            "req-1",
            None,
            std::time::Instant::now(),
            &targets,
            crate::http_io::ResponseBodyMode::Normal,
        )
        .await;
        assert!(slow_drain_closes() > before, "slow drain close counter advances");
    }
}
