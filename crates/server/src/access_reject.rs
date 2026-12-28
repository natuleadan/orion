//! Pre-dispatch rejection response writers shared by HTTP listeners.

use std::time::Instant;

use orion_contracts::DomainError;

use crate::http_io::{
    ConnectionDisposition, ResponseBodyMode, ResponseVersion, ResponseWriteOptions,
    write_response_with_version,
};
use crate::http_server::TransportSecurity;
use crate::route_policies::TelemetryGate;

use super::{AccessLogRuntime, LogCapture, elapsed_ms, unix_ms_u64};

/// Writes a pre-dispatch rejection response, then records it.
///
/// The wire status is `status` (callers pass the exact code they used to
/// write before this helper existed); the problem body keeps the shape
/// of `err`. Access-log policy and sampling still decide emission.
pub(crate) async fn reject_observed<S>(
    stream: &mut S,
    runtime: Option<&AccessLogRuntime>,
    capture: Option<&LogCapture>,
    started: Instant,
    status: u16,
    err: &DomainError,
    gate: TelemetryGate,
) where
    S: tokio::io::AsyncWrite + Unpin,
{
    reject_observed_with_security(
        stream,
        runtime,
        capture,
        started,
        status,
        err,
        TransportSecurity::Plain,
        gate,
    )
    .await;
}

/// Writes a pre-dispatch rejection with explicit [`TransportSecurity`], then records it.
#[expect(clippy::too_many_arguments, reason = "rejection writer carries logging context, security mode and telemetry gate")]
pub(crate) async fn reject_observed_with_security<S>(
    stream: &mut S,
    runtime: Option<&AccessLogRuntime>,
    capture: Option<&LogCapture>,
    started: Instant,
    status: u16,
    err: &DomainError,
    security: TransportSecurity,
    gate: TelemetryGate,
) where
    S: tokio::io::AsyncWrite + Unpin,
{
    reject_observed_with_security_mode(
        stream,
        runtime,
        capture,
        started,
        status,
        err,
        security,
        ResponseBodyMode::Normal,
        ResponseVersion::Http11,
        gate,
    )
    .await;
}

/// Writes a pre-dispatch rejection with an explicit response version (1.0 forces close).
#[expect(clippy::too_many_arguments, reason = "rejection writer carries logging context, mode and version")]
pub(crate) async fn reject_observed_with_version<S>(
    stream: &mut S,
    runtime: Option<&AccessLogRuntime>,
    capture: Option<&LogCapture>,
    started: Instant,
    status: u16,
    err: &DomainError,
    security: TransportSecurity,
    version: ResponseVersion,
    gate: TelemetryGate,
) where
    S: tokio::io::AsyncWrite + Unpin,
{
    let duration_ms = elapsed_ms(started);
    gate.record_http_outcome(status, started);
    let ts = unix_ms_u64();
    let request_id = capture
        .map(|cap| cap.request_id.as_str())
        .filter(|id| !id.is_empty())
        .map_or_else(|| format!("req-{ts:016x}"), str::to_owned);
    let body = crate::http_dispatch::error_body_correlated(err, &request_id, ts);
    if let Some(runtime) = runtime {
        let response_body_bytes = u64::try_from(body.len()).unwrap_or(u64::MAX);
        runtime.emit_captured(capture, status, duration_ms, response_body_bytes, Some(err.code()));
    }
    let mut headers = crate::http_dispatch::correlation_headers(&request_id, ts);
    headers.insert(String::from("content-type"), String::from("application/problem+json"));
    let mut options = ResponseWriteOptions::http11(
        security,
        crate::server_config::ServerTimeouts::default(),
        ConnectionDisposition::Close,
    );
    options.version = version;
    let _ = write_response_with_version(stream, status, &body, &headers, options).await;
}

/// Writes a pre-dispatch rejection honoring the response body mode (`HEAD` suppresses body bytes).
#[expect(clippy::too_many_arguments, reason = "rejection writer carries logging context and response mode")]
pub(crate) async fn reject_observed_with_security_mode<S>(
    stream: &mut S,
    runtime: Option<&AccessLogRuntime>,
    capture: Option<&LogCapture>,
    started: Instant,
    status: u16,
    err: &DomainError,
    security: TransportSecurity,
    body_mode: ResponseBodyMode,
    version: ResponseVersion,
    gate: TelemetryGate,
) where
    S: tokio::io::AsyncWrite + Unpin,
{
    let duration_ms = elapsed_ms(started);
    gate.record_http_outcome(status, started);
    let ts = unix_ms_u64();
    let request_id = capture
        .map(|cap| cap.request_id.as_str())
        .filter(|id| !id.is_empty())
        .map_or_else(|| format!("req-{ts:016x}"), str::to_owned);
    let body = crate::http_dispatch::error_body_correlated(err, &request_id, ts);
    if let Some(runtime) = runtime {
        let response_body_bytes = u64::try_from(body.len()).unwrap_or(u64::MAX);
        runtime.emit_captured(capture, status, duration_ms, response_body_bytes, Some(err.code()));
    }
    let mut headers = crate::http_dispatch::correlation_headers(&request_id, ts);
    headers.insert(String::from("content-type"), String::from("application/problem+json"));
    let mut options = ResponseWriteOptions::http11(
        security,
        crate::server_config::ServerTimeouts::default(),
        ConnectionDisposition::Close,
    )
    .with_body_mode(body_mode);
    options.version = version;
    let _ = write_response_with_version(stream, status, &body, &headers, options).await;
}

/// Closes a rejected connection without resetting it.
///
/// Half-closes the write side so the rejection reaches the peer, then
/// briefly drains whatever the peer already sent: dropping a socket
/// with unread input makes the kernel RST the connection, which on
/// some platforms (Windows) discards the rejection before the peer
/// reads it. The drain is time-bounded so a silent peer cannot stall
/// the accept loop.
pub(crate) async fn graceful_reject_close<S>(stream: &mut S)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let _ = stream.shutdown().await;
    let mut scratch = [0_u8; 512];
    let drain = async {
        loop {
            match stream.read(&mut scratch).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    };
    let _ = tokio::time::timeout(std::time::Duration::from_millis(50), drain).await;
}

#[cfg(test)]
mod tests {
    use super::reject_observed_with_security_mode;
    use crate::http_io::{ResponseBodyMode, ResponseVersion};
    use crate::route_policies::TelemetryGate;
    use crate::http_version::TransportSecurity;
    use orion_contracts::{DomainError, ErrorKind};

    #[tokio::test]
    async fn predispatch_rejection_honors_http10_version() {
        let mut stream: Vec<u8> = Vec::new();
        let err = DomainError::new(ErrorKind::Unavailable, "ADMISSION_FULL", "admission full");
        reject_observed_with_security_mode(
            &mut stream,
            None,
            None,
            std::time::Instant::now(),
            503,
            &err,
            TransportSecurity::Plain,
            ResponseBodyMode::Normal,
            ResponseVersion::Http10,
            TelemetryGate::Off,
        )
        .await;
        let text = String::from_utf8(stream).expect("utf8 wire");
        assert!(text.starts_with("HTTP/1.0 503"), "rejection keeps the 1.0 version: {text}");
    }
}
