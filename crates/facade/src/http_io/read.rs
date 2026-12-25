//! HTTP/1.1 request reading: buffered head scan, body framing and parsing.

use std::collections::BTreeMap;
use std::time::Duration;

use orion_contracts::{DomainError, ErrorKind};
use tokio::io::AsyncReadExt;

use crate::http_server::{HttpRequest, MAX_BODY_BYTES};
use crate::http_util::{bad_request, headers_too_large};
use crate::pipeline::HttpKeepAliveBuffer;
use crate::server_config::{ContinueMode, HttpLimits, ServerTimeouts};

use super::{ReadRequestOutcome, RequestSlot, ResponseVersion};
use super::head::{expects_continue, parse_head_lines, write_continue};
use super::timer::HeaderTimer;

/// Reusable per-read settings shared by the buffered request reader entry points.
#[derive(Debug, Clone)]
pub(crate) struct ReadOptions {
    pub(crate) timeouts: ServerTimeouts,
    pub(crate) slot: RequestSlot,
    pub(crate) limits: HttpLimits,
    pub(crate) continue_mode: ContinueMode,
    pub(crate) request_decoders: crate::http_gunzip::RequestDecoders,
}

impl ReadOptions {
    /// Builds options with default limits and `100-continue` disabled.
    pub(crate) fn new(timeouts: ServerTimeouts, slot: RequestSlot) -> Self {
        Self { timeouts, slot, limits: HttpLimits::new(), continue_mode: ContinueMode::Disabled,
            request_decoders: crate::http_gunzip::RequestDecoders::default() }
    }
}

/// Reads at least one chunk into `buffer.raw_buf_mut()`, returning `0` on EOF.
///
/// The read lands directly in the spare capacity of the reusable buffer
/// (`resize` + `read` + `truncate`), so no intermediate chunk is copied.
/// A zero-length spare window falls back to a single-byte probe so EOF is
/// still observable.
/// Retained per-connection read window; each socket read lands in spare
/// capacity up to this size, so a typical head arrives in one read.
const READ_WINDOW: usize = 8 * 1024;

pub(crate) async fn read_into_buffer<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    buffer: &mut HttpKeepAliveBuffer,
) -> Result<usize, DomainError> {
    let base = ensure_read_window(buffer);
    let spare = buffer.raw_capacity().clamp(1, READ_WINDOW);
    buffer.raw_resize(base + spare);
    let read = stream
        .read(&mut buffer.raw_buf_mut()[base..])
        .await
        .map_err(|_err| bad_request("read failed"))?;
    buffer.raw_truncate(base + read);
    Ok(read)
}

/// Reserves the read window up front so a full 2 KiB read never reallocates.
///
/// The consumed prefix is compacted first when it is at least half of the
/// buffer, so keep-alive never accumulates stale head bytes in the live view.
fn ensure_read_window(buffer: &mut HttpKeepAliveBuffer) -> usize {
    if buffer.read_offset() >= buffer.raw_len().saturating_sub(buffer.read_offset()) && buffer.read_offset() > 0 {
        buffer.compact_prefix();
    }
    let base = buffer.raw_buf().len();
    if buffer.raw_capacity() < READ_WINDOW {
        buffer.raw_reserve_extra(READ_WINDOW);
    }
    base
}

pub(crate) async fn wait_first_byte_or_eof<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    buffer: &mut HttpKeepAliveBuffer,
    timeouts: ServerTimeouts,
    slot: RequestSlot,
    timer: Option<&mut HeaderTimer>,
) -> Result<bool, DomainError> {
    if !buffer.raw_buf().is_empty() {
        return Ok(true);
    }
    let budget_ms = match slot {
        RequestSlot::Initial => timeouts.read_header_ms,
        RequestSlot::Subsequent => timeouts.idle_keepalive_ms,
    };
    let budget = crate::server_config::deadline_budget(budget_ms);
    let (timed_out, read_result) = match timer {
        Some(timer) => {
            let mut sleep = timer.armed(budget);
            tokio::select! {
                biased;
                () = sleep.as_mut() => (true, Ok(0)),
                outcome = read_into_buffer(stream, buffer) => (false, outcome),
            }
        }
        None => match tokio::time::timeout(budget, read_into_buffer(stream, buffer)).await {
            Ok(outcome) => (false, outcome),
            Err(_elapsed) => (true, Ok(0)),
        },
    };
    if timed_out {
        return match slot {
            RequestSlot::Initial => Err(header_timeout_error()),
            RequestSlot::Subsequent => Ok(false),
        };
    }
    match read_result {
        Ok(0) => match slot {
            RequestSlot::Initial => Err(bad_request("empty request")),
            RequestSlot::Subsequent => Ok(false),
        },
        Ok(_) => Ok(true),
        Err(err) => Err(err),
    }
}

/// Resolves the body framing from the parsed head, rejecting conflicting or unsupported headers.
fn resolve_body_framing(headers: &BTreeMap<String, String>, max_body: usize) -> Result<Option<usize>, DomainError> {
    if headers.contains_key("transfer-encoding") && headers.contains_key("content-length") {
        return Err(DomainError::new(ErrorKind::BadRequest, "HTTP_SMUGGLING_CONFLICT", "conflicting transfer-encoding and content-length headers"));
    }
    let Some(te) = headers.get("transfer-encoding") else { return Ok(Some(max_body)) };
    let codings: Vec<String> = te.split(',').map(|c| c.trim().to_ascii_lowercase()).filter(|c| !c.is_empty()).collect();
    if codings.as_slice() != ["chunked"] {
        return Err(bad_request("unsupported transfer-encoding"));
    }
    Ok(None)
}

/// Parses the buffered head and records the response version of the parsed request.
async fn read_head<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    buffer: &mut HttpKeepAliveBuffer,
    options: ReadOptions,
    timer: Option<&mut HeaderTimer>,
) -> Result<(String, String, BTreeMap<String, String>, bool), DomainError> {
    let ReadOptions { timeouts, limits, .. } = options;
    let head_budget = crate::server_config::deadline_budget(timeouts.read_header_ms);
    let head_end = read_header_end(stream, buffer, head_budget, timeouts.header_progress_window(), timer, limits).await?;
    let head = std::str::from_utf8(&buffer.raw_buf()[..head_end]).map_err(|_err| bad_request("invalid head"))?;
    let parsed = match parse_head_lines(head, limits.max_headers, limits.http_version) {
        Ok(parsed) => parsed,
        Err(err) => {
            if head.lines().next().is_some_and(|line| line.ends_with(" HTTP/1.0")) {
                buffer.set_last_http10(ResponseVersion::Http10);
            }
            return Err(err);
        }
    };
    let continue_requested = matches!(options.continue_mode, ContinueMode::Enabled)
        && expects_continue(&parsed.headers, parsed.version);
    buffer.drain_raw(head_end);
    buffer.set_last_http10(parsed.version);
    Ok((parsed.method, parsed.path, parsed.headers, continue_requested))
}

#[expect(clippy::too_many_arguments, reason = "request-reading pipeline carries stream, buffer, head fields and limits")]
async fn finish_body<S>(
    stream: &mut S,
    buffer: &mut HttpKeepAliveBuffer,
    method: String,
    path: String,
    headers: &mut BTreeMap<String, String>,
    max_body: usize,
    timeouts: ServerTimeouts,
    limits: HttpLimits,
    timer: Option<&mut HeaderTimer>,
    request_decoders: &crate::http_gunzip::RequestDecoders,
) -> Result<ReadRequestOutcome, DomainError>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let body_budget = crate::server_config::deadline_budget(timeouts.read_body_ms);
    let body = if let Some(bound) = resolve_body_framing(headers, max_body)? {
        let body_len = headers.get("content-length").map(|value| value.parse::<usize>().map_err(|_err| bad_request("invalid length"))).transpose()?.unwrap_or(0);
        if body_len > bound {
            return Err(DomainError::new(ErrorKind::PayloadTooLarge, "HTTP_BODY_TOO_LARGE", "request body exceeds maximum size"));
        }
        read_fixed_body(stream, buffer, body_len, body_budget, timer).await?
    } else {
        crate::http_chunked::decode_chunked_body_with_limits(stream, buffer, max_body, body_budget, &limits).await?
    };
    let body = crate::http_gunzip::decode_gzip_if_needed(headers, body, max_body, request_decoders)?;
    Ok(ReadRequestOutcome::Request(HttpRequest {
        method,
        path,
        headers: std::mem::take(headers),
        body,
        is_http2: false,
    }))
}

/// Finds `\r\n\r\n` resuming the scan at `scanned - 3` so repeated reads
/// never re-walk bytes already inspected.
pub(crate) fn find_header_end(buffer: &[u8], scanned: &mut usize) -> Option<usize> {
    let start = scanned.saturating_sub(3).min(buffer.len());
    let tail = &buffer[start..];
    if let Some(rel) = tail.windows(4).position(|w| w == b"\r\n\r\n") {
        let pos = start + rel + 4;
        *scanned = buffer.len();
        return Some(pos);
    }
    *scanned = buffer.len();
    None
}

fn header_timeout_error() -> DomainError {
    DomainError::new(ErrorKind::RequestTimeout, "HTTP_READ_HEADER_TIMEOUT", "request header read timed out")
}

fn body_timeout_error() -> DomainError {
    DomainError::new(ErrorKind::RequestTimeout, "HTTP_READ_BODY_TIMEOUT", "request body read timed out")
}

/// Progressive head read: the deadline extends by `step` on every
/// progress-making read, never past `cap` from the first attempt.
async fn read_header_end_progressive<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    buffer: &mut HttpKeepAliveBuffer,
    max_header_bytes: usize,
    initial_budget: Duration,
    step: Duration,
    cap: Duration,
) -> Result<usize, DomainError> {
    let start = tokio::time::Instant::now();
    let mut window = initial_budget;
    let mut scanned = 0_usize;
    loop {
        if let Some(pos) = find_header_end(buffer.raw_buf(), &mut scanned) {
            return if pos > max_header_bytes { Err(headers_too_large("header block too large")) } else { Ok(pos) };
        }
        if buffer.raw_buf().len() > max_header_bytes {
            return Err(headers_too_large("header block too large"));
        }
        let remaining_cap = cap.saturating_sub(start.elapsed());
        if remaining_cap.is_zero() {
            return Err(header_timeout_error());
        }
        match tokio::time::timeout(window.min(remaining_cap), read_into_buffer(stream, buffer)).await {
            Err(_elapsed) => return Err(header_timeout_error()),
            Ok(Ok(0)) => return Err(bad_request("incomplete request")),
            Ok(Ok(_)) => window = step,
            Ok(Err(error)) => return Err(error),
        }
    }
}

async fn read_header_end_with<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    buffer: &mut HttpKeepAliveBuffer,
    mut sleep: Option<std::pin::Pin<&mut tokio::time::Sleep>>,
    max_header_bytes: usize,
    initial_budget: Duration,
    progress: Option<(Duration, Duration)>,
) -> Result<usize, DomainError> {
    if let Some((step, cap)) = progress {
        return read_header_end_progressive(stream, buffer, max_header_bytes, initial_budget, step, cap).await;
    }
    let mut scanned = 0_usize;
    loop {
        if let Some(pos) = find_header_end(buffer.raw_buf(), &mut scanned) {
            return if pos > max_header_bytes { Err(headers_too_large("header block too large")) } else { Ok(pos) };
        }
        if buffer.raw_buf().len() > max_header_bytes {
            return Err(headers_too_large("header block too large"));
        }
        let read_fut = read_into_buffer(stream, buffer);
        let read = match sleep.as_mut() {
            Some(timer) => {
                tokio::select! {
                    biased;
                    () = timer.as_mut() => return Err(header_timeout_error()),
                    outcome = read_fut => outcome?,
                }
            }
            None => read_fut.await?,
        };
        if read == 0 {
            return Err(bad_request("incomplete request"));
        }
    }
}

pub(crate) async fn read_header_end<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    buffer: &mut HttpKeepAliveBuffer,
    head_budget: Duration,
    progress: Option<(Duration, Duration)>,
    timer: Option<&mut HeaderTimer>,
    limits: HttpLimits,
) -> Result<usize, DomainError> {
    let max_header_bytes = limits.max_header_bytes.max(1);
    let mut scanned = 0_usize;
    if let Some(pos) = find_header_end(buffer.raw_buf(), &mut scanned) {
        return if pos > max_header_bytes { Err(headers_too_large("header block too large")) } else { Ok(pos) };
    }
    if buffer.raw_buf().len() > max_header_bytes {
        return Err(headers_too_large("header block too large"));
    }
    if let Some(timer) = timer {
        let sleep = timer.armed(head_budget);
        read_header_end_with(stream, buffer, Some(sleep), max_header_bytes, head_budget, progress).await
    } else {
        let sleep = tokio::time::sleep(head_budget);
        let mut pinned = Box::pin(sleep);
        read_header_end_with(stream, buffer, Some(pinned.as_mut()), max_header_bytes, head_budget, progress).await
    }
}

pub(crate) async fn read_fixed_body<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    buffer: &mut HttpKeepAliveBuffer,
    body_len: usize,
    body_budget: Duration,
    timer: Option<&mut HeaderTimer>,
) -> Result<Vec<u8>, DomainError> {
    if body_len > 0 && buffer.raw_buf().len() < body_len {
        match timer {
            Some(timer) => {
                let mut sleep = timer.armed(body_budget);
                while buffer.raw_buf().len() < body_len {
                    let read = tokio::select! {
                        biased;
                        () = sleep.as_mut() => return Err(body_timeout_error()),
                        outcome = read_into_buffer(stream, buffer) => outcome?,
                    };
                    if read == 0 {
                        break;
                    }
                }
            }
            None => {
                tokio::time::timeout(body_budget, async {
                    while buffer.raw_buf().len() < body_len {
                        if read_into_buffer(stream, buffer).await? == 0 {
                            break;
                        }
                    }
                    Ok::<(), DomainError>(())
                })
                .await
                .map_err(|_elapsed| body_timeout_error())??;
            }
        }
    }
    if buffer.raw_buf().len() < body_len {
        return Err(bad_request("incomplete request body"));
    }
    let body = buffer.raw_buf()[..body_len].to_vec();
    buffer.drain_raw(body_len);
    Ok(body)
}

/// Reserved head/body state shared by the request-reader entry points.
struct ParsedHead {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    max_body: usize,
    continue_requested: bool,
}

/// Wait for the first byte, scan the head and resolve the body cap; `None` is a clean EOF.
async fn read_request_head<S, F>(
    stream: &mut S,
    buffer: &mut HttpKeepAliveBuffer,
    max_body_for: F,
    options: ReadOptions,
    mut timer: Option<&mut HeaderTimer>,
) -> Result<Option<ParsedHead>, DomainError>
where
    S: tokio::io::AsyncRead + Unpin,
    F: FnOnce(&str) -> usize,
{
    buffer.reserve_raw_capacity(READ_WINDOW);
    if !wait_first_byte_or_eof(stream, buffer, options.timeouts, options.slot, timer.as_deref_mut()).await? {
        return Ok(None);
    }
    let (method, path, headers, continue_requested) = read_head(stream, buffer, options, timer).await?;
    let max_body = max_body_for(&path);
    Ok(Some(ParsedHead { method, path, headers, max_body, continue_requested }))
}

/// Body read after a parsed (and optionally answered) head.
async fn finish_parsed<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    buffer: &mut HttpKeepAliveBuffer,
    head: ParsedHead,
    options: ReadOptions,
    timer: Option<&mut HeaderTimer>,
) -> Result<ReadRequestOutcome, DomainError> {
    let ParsedHead { method, path, mut headers, max_body, .. } = head;
    finish_body(stream, buffer, method, path, &mut headers, max_body, options.timeouts, options.limits, timer, &options.request_decoders).await
}

/// Parses the next HTTP/1.1 request from a reusable socket buffer.
///
/// # Errors
///
/// Returns [`DomainError`] (`RequestTimeout` `408`, `PayloadTooLarge` `413`, or `400`).
pub(crate) async fn read_request_buffered<S, F>(
    stream: &mut S,
    buffer: &mut HttpKeepAliveBuffer,
    max_body_for: F,
    options: ReadOptions,
) -> Result<ReadRequestOutcome, DomainError>
where
    S: tokio::io::AsyncRead + Unpin,
    F: FnOnce(&str) -> usize,
{
    let request_decoders = options.request_decoders.clone(); let timeouts_copy = options.timeouts; let limits_copy = options.limits;
    let Some(head) = read_request_head(stream, buffer, max_body_for, options, None).await? else {
        return Ok(ReadRequestOutcome::Eof);
    };
    let ParsedHead { method, path, mut headers, max_body, .. } = head;
    finish_body(stream, buffer, method, path, &mut headers, max_body, timeouts_copy, limits_copy, None, &request_decoders).await
}

/// Reads with an optional reusable header timer and `100 Continue` support.
pub(crate) async fn read_request_buffered_with_continue<S, F>(
    stream: &mut S,
    buffer: &mut HttpKeepAliveBuffer,
    max_body_for: F,
    options: ReadOptions,
    mut timer: Option<&mut HeaderTimer>,
) -> Result<ReadRequestOutcome, DomainError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    F: FnOnce(&str) -> usize,
{
    let options = options.clone(); let Some(head) = read_request_head(stream, buffer, max_body_for, options.clone(), timer.as_deref_mut()).await? else {
        return Ok(ReadRequestOutcome::Eof);
    };
    if head.continue_requested {
        write_continue(stream).await?;
    }
    finish_parsed(stream, buffer, head, options, timer).await
}

/// Reads with explicit `HttpLimits` and an optional timer (no interim `100 Continue`).
#[cfg(test)]
pub(crate) async fn read_request_buffered_with_limits<S, F>(
    stream: &mut S,
    buffer: &mut HttpKeepAliveBuffer,
    max_body_for: F,
    options: ReadOptions,
    mut timer: Option<&mut HeaderTimer>,
) -> Result<ReadRequestOutcome, DomainError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    F: FnOnce(&str) -> usize,
{
    let options = options.clone();
    let Some(head) = read_request_head(stream, buffer, max_body_for, options.clone(), timer.as_deref_mut()).await? else {
        return Ok(ReadRequestOutcome::Eof);
    };
    finish_parsed(stream, buffer, head, options, timer).await
}


/// Default cap adapter preserving existing `read_request` bounds.
pub(crate) async fn read_request_default<S, F>(
    stream: &mut S,
    max_body_for: F,
) -> Result<HttpRequest, DomainError>
where
    S: tokio::io::AsyncRead + Unpin,
    F: FnOnce(&str) -> usize,
{
    let _ = MAX_BODY_BYTES;
    read_request_with_timeouts(stream, max_body_for, ServerTimeouts::default()).await
}

/// Parses one HTTP/1.1 request using explicit header and body timeout bounds.
///
/// # Errors
///
/// Returns [`DomainError`] (`RequestTimeout` `408`) when reading headers or
/// body exceeds `timeouts`, or [`ErrorKind::PayloadTooLarge`] (`413`) on overflow.
pub(crate) async fn read_request_with_timeouts<S, F>(
    stream: &mut S,
    max_body_for: F,
    timeouts: ServerTimeouts,
) -> Result<HttpRequest, DomainError>
where
    S: tokio::io::AsyncRead + Unpin,
    F: FnOnce(&str) -> usize,
{
    let mut buffer = HttpKeepAliveBuffer::new();
    let options = ReadOptions::new(timeouts, RequestSlot::Initial);
    match read_request_buffered(stream, &mut buffer, max_body_for, options).await? {
        ReadRequestOutcome::Request(request) => Ok(request),
        ReadRequestOutcome::Eof => Err(bad_request("empty request")),
    }
}
