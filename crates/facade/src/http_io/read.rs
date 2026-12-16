//! HTTP/1.1 request reading: buffered head scan, body framing and parsing.

use std::collections::BTreeMap;
use std::time::Duration;

use orion_contracts::{DomainError, ErrorKind};
use tokio::io::AsyncReadExt;

use crate::http_server::{HttpRequest, MAX_BODY_BYTES};
use crate::http_util::bad_request;
use crate::pipeline::HttpKeepAliveBuffer;
use crate::server_config::{ContinueMode, HttpLimits, HttpVersionPolicy, ServerTimeouts};

use super::{ReadRequestOutcome, RequestSlot, ResponseVersion};

/// Reusable per-read settings shared by the buffered request reader entry points.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ReadOptions {
    pub(crate) timeouts: ServerTimeouts,
    pub(crate) slot: RequestSlot,
    pub(crate) limits: HttpLimits,
    pub(crate) continue_mode: ContinueMode,
}

impl ReadOptions {
    /// Builds options with default limits and `100-continue` disabled.
    pub(crate) const fn new(timeouts: ServerTimeouts, slot: RequestSlot) -> Self {
        Self { timeouts, slot, limits: HttpLimits::new(), continue_mode: ContinueMode::Disabled }
    }
}

/// Reads at least one chunk into `buffer.raw_buf_mut()`, returning `0` on EOF.
///
/// The read lands directly in the spare capacity of the reusable buffer
/// (`resize` + `read` + `truncate`), so no intermediate chunk is copied.
/// A zero-length spare window falls back to a single-byte probe so EOF is
/// still observable.
pub(crate) async fn read_into_buffer<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    buffer: &mut HttpKeepAliveBuffer,
) -> Result<usize, DomainError> {
    const READ_WINDOW: usize = 2_048;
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
    if buffer.raw_capacity() < 2_048 {
        buffer.raw_reserve_extra(2_048);
    }
    base
}

pub(crate) async fn wait_first_byte_or_eof<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    buffer: &mut HttpKeepAliveBuffer,
    timeouts: ServerTimeouts,
    slot: RequestSlot,
) -> Result<bool, DomainError> {
    if !buffer.raw_buf().is_empty() {
        return Ok(true);
    }
    let budget_ms = match slot {
        RequestSlot::Initial => timeouts.read_header_ms,
        RequestSlot::Subsequent => timeouts.idle_keepalive_ms,
    }
    .max(1);
    let read_res = tokio::time::timeout(Duration::from_millis(budget_ms), read_into_buffer(stream, buffer)).await;
    match read_res {
        Ok(Ok(0)) => match slot {
            RequestSlot::Initial => Err(bad_request("empty request")),
            RequestSlot::Subsequent => Ok(false),
        },
        Ok(Ok(_)) => Ok(true),
        Ok(Err(err)) => Err(err),
        Err(_elapsed) => match slot {
            RequestSlot::Initial => Err(header_timeout_error()),
            RequestSlot::Subsequent => Ok(false),
        },
    }
}

/// Reusable per-connection deadline timer for header reads.
///
/// One `Sleep` is allocated on first use and re-armed with `reset` for every
/// later header read, so keep-alive traffic pays one timer registration per
/// connection instead of one per request.
pub(crate) struct HeaderTimer {
    pub(crate) sleep: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
}

impl HeaderTimer {
    /// Creates an unarmed timer slot.
    pub(crate) const fn new() -> Self {
        Self { sleep: None }
    }

    /// Returns a re-armed sleep future for `budget`, allocating once.
    fn armed(&mut self, budget: Duration) -> std::pin::Pin<&mut tokio::time::Sleep> {
        let deadline = tokio::time::Instant::now() + budget;
        let sleep = self.sleep.get_or_insert_with(|| Box::pin(tokio::time::sleep_until(deadline)));
        sleep.as_mut().reset(deadline);
        sleep.as_mut()
    }
}

/// Writes an interim `100 Continue` response before the body is read.
async fn write_continue<S: tokio::io::AsyncWrite + Unpin>(stream: &mut S) -> Result<(), DomainError> {
    use tokio::io::AsyncWriteExt as _;
    stream
        .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
        .await
        .map_err(|_err| bad_request("write 100 continue failed"))
}

/// True when the parsed head explicitly expects `100-continue` on HTTP/1.1.
fn expects_continue(version: &str, headers: &BTreeMap<String, String>) -> bool {
    version == "HTTP/1.1"
        && headers
            .get("expect")
            .is_some_and(|value| value.trim().eq_ignore_ascii_case("100-continue"))
}

/// Resolves the body framing from the parsed head, rejecting conflicting or unsupported headers.
fn resolve_body_framing(headers: &BTreeMap<String, String>, max_body: usize) -> Result<Option<usize>, DomainError> {
    if headers.contains_key("transfer-encoding") && headers.contains_key("content-length") {
        return Err(DomainError::new(ErrorKind::InvalidInput, "HTTP_SMUGGLING_CONFLICT", "conflicting transfer-encoding and content-length headers"));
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
    let head_budget = Duration::from_millis(timeouts.read_header_ms.max(1));
    let head_end = read_header_end(stream, buffer, head_budget, timer, limits).await?;
    let head = std::str::from_utf8(&buffer.raw_buf()[..head_end]).map_err(|_err| bad_request("invalid head"))?.to_owned();
    buffer.drain_raw(head_end);
    // Extract the request-line version before parse_head_lines drops it.
    let version = head.split_whitespace().nth(2).unwrap_or("HTTP/1.1").to_owned();
    let (method, path, headers) = parse_head_lines(&head, limits.max_headers, limits.http_version)?;
    buffer.set_last_http10(if version == "HTTP/1.0" { ResponseVersion::Http10 } else { ResponseVersion::Http11 });
    let continue_requested = matches!(options.continue_mode, ContinueMode::Enabled) && expects_continue(&version, &headers);
    Ok((method, path, headers, continue_requested))
}

#[expect(clippy::too_many_arguments, reason = "request-reading pipeline carries stream, buffer, head fields and limits")]
async fn finish_body<S>(
    stream: &mut S,
    buffer: &mut HttpKeepAliveBuffer,
    method: &str,
    path: &str,
    headers: &mut BTreeMap<String, String>,
    max_body: usize,
    timeouts: ServerTimeouts,
    limits: HttpLimits,
) -> Result<ReadRequestOutcome, DomainError>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let body_budget = Duration::from_millis(timeouts.read_body_ms.max(1));
    let body = if let Some(bound) = resolve_body_framing(headers, max_body)? {
        let body_len = headers.get("content-length").map(|value| value.parse::<usize>().map_err(|_err| bad_request("invalid length"))).transpose()?.unwrap_or(0);
        if body_len > bound {
            return Err(DomainError::new(ErrorKind::PayloadTooLarge, "HTTP_BODY_TOO_LARGE", "request body exceeds maximum size"));
        }
        read_fixed_body(stream, buffer, body_len, body_budget).await?
    } else {
        crate::http_chunked::decode_chunked_body(stream, buffer, max_body, body_budget).await?
    };
    let body = crate::http_gunzip::decode_gzip_if_needed(headers, body, max_body)?;
    let _ = (method, path, limits);
    Ok(ReadRequestOutcome::Request(HttpRequest {
        method: method.to_ascii_uppercase(),
        path: path.to_owned(),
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

async fn read_header_end_with<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    buffer: &mut HttpKeepAliveBuffer,
    mut sleep: Option<std::pin::Pin<&mut tokio::time::Sleep>>,
    max_header_bytes: usize,
) -> Result<usize, DomainError> {
    let mut scanned = 0_usize;
    loop {
        if let Some(pos) = find_header_end(buffer.raw_buf(), &mut scanned) {
            return if pos > max_header_bytes { Err(bad_request("header block too large")) } else { Ok(pos) };
        }
        if buffer.raw_buf().len() > max_header_bytes {
            return Err(bad_request("header block too large"));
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
    timer: Option<&mut HeaderTimer>,
    limits: HttpLimits,
) -> Result<usize, DomainError> {
    let max_header_bytes = limits.max_header_bytes.max(1);
    let mut scanned = 0_usize;
    if let Some(pos) = find_header_end(buffer.raw_buf(), &mut scanned) {
        return if pos > max_header_bytes { Err(bad_request("header block too large")) } else { Ok(pos) };
    }
    if buffer.raw_buf().len() > max_header_bytes {
        return Err(bad_request("header block too large"));
    }
    if let Some(timer) = timer {
        let sleep = timer.armed(head_budget);
        read_header_end_with(stream, buffer, Some(sleep), max_header_bytes).await
    } else {
        let sleep = tokio::time::sleep(head_budget);
        let mut pinned = Box::pin(sleep);
        read_header_end_with(stream, buffer, Some(pinned.as_mut()), max_header_bytes).await
    }
}

pub(crate) async fn read_fixed_body<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    buffer: &mut HttpKeepAliveBuffer,
    body_len: usize,
    body_budget: Duration,
) -> Result<Vec<u8>, DomainError> {
    if body_len > 0 && buffer.raw_buf().len() < body_len {
        tokio::time::timeout(body_budget, async {
            while buffer.raw_buf().len() < body_len {
                if read_into_buffer(stream, buffer).await? == 0 {
                    break;
                }
            }
            Ok::<(), DomainError>(())
        })
        .await
        .map_err(|_elapsed| DomainError::new(ErrorKind::RequestTimeout, "HTTP_READ_BODY_TIMEOUT", "request body read timed out"))??;
    }
    let available = body_len.min(buffer.raw_buf().len());
    let body = buffer.raw_buf()[..available].to_vec();
    buffer.drain_raw(available);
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
    timer: Option<&mut HeaderTimer>,
) -> Result<Option<ParsedHead>, DomainError>
where
    S: tokio::io::AsyncRead + Unpin,
    F: FnOnce(&str) -> usize,
{
    buffer.reserve_raw_capacity(2_048);
    if !wait_first_byte_or_eof(stream, buffer, options.timeouts, options.slot).await? {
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
) -> Result<ReadRequestOutcome, DomainError> {
    let ParsedHead { method, path, mut headers, max_body, .. } = head;
    finish_body(stream, buffer, &method, &path, &mut headers, max_body, options.timeouts, options.limits).await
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
    let Some(head) = read_request_head(stream, buffer, max_body_for, options, None).await? else {
        return Ok(ReadRequestOutcome::Eof);
    };
    finish_body(stream, buffer, &head.method, &head.path, &mut { head.headers }, head.max_body, options.timeouts, options.limits).await
}

/// Reads with an optional reusable header timer and `100 Continue` support.
pub(crate) async fn read_request_buffered_with_continue<S, F>(
    stream: &mut S,
    buffer: &mut HttpKeepAliveBuffer,
    max_body_for: F,
    options: ReadOptions,
    timer: Option<&mut HeaderTimer>,
) -> Result<ReadRequestOutcome, DomainError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    F: FnOnce(&str) -> usize,
{
    let Some(head) = read_request_head(stream, buffer, max_body_for, options, timer).await? else {
        return Ok(ReadRequestOutcome::Eof);
    };
    if head.continue_requested {
        write_continue(stream).await?;
    }
    finish_parsed(stream, buffer, head, options).await
}

/// Reads with explicit `HttpLimits` and an optional timer (no interim `100 Continue`).
#[cfg(test)]
pub(crate) async fn read_request_buffered_with_limits<S, F>(
    stream: &mut S,
    buffer: &mut HttpKeepAliveBuffer,
    max_body_for: F,
    options: ReadOptions,
    timer: Option<&mut HeaderTimer>,
) -> Result<ReadRequestOutcome, DomainError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    F: FnOnce(&str) -> usize,
{
    let Some(head) = read_request_head(stream, buffer, max_body_for, options, timer).await? else {
        return Ok(ReadRequestOutcome::Eof);
    };
    finish_parsed(stream, buffer, head, options).await
}

fn parse_head_lines(
    head: &str,
    max_headers: Option<usize>,
    version_policy: HttpVersionPolicy,
) -> Result<(String, String, BTreeMap<String, String>), DomainError> {
    let mut lines = head.split("\r\n");
    let request_line = lines.next().ok_or_else(|| bad_request("missing request line"))?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().ok_or_else(|| bad_request("missing method"))?;
    let path = parts.next().ok_or_else(|| bad_request("missing path"))?;
    let version = parts.next().unwrap_or("HTTP/1.1");
    let allowed = version == "HTTP/1.1" || (matches!(version_policy, HttpVersionPolicy::Allow10) && version == "HTTP/1.0");
    if !allowed {
        return Err(bad_request("unsupported version"));
    }
    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    let mut count = 0_usize;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        count += 1;
        if max_headers.is_some_and(|limit| count > limit) {
            return Err(bad_request("too many headers"));
        }
        push_header_line(&mut headers, line)?;
    }
    Ok((method.to_ascii_uppercase(), path.to_owned(), headers))
}

/// Parses one `name: value` header line and folds duplicates into the header map.
fn push_header_line(headers: &mut BTreeMap<String, String>, line: &str) -> Result<(), DomainError> {
    let (name, value) = line.split_once(':').ok_or_else(|| bad_request("invalid header"))?;
    let trimmed_name = name.trim();
    if trimmed_name.is_empty() || trimmed_name.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(bad_request("invalid header"));
    }
    let key = trimmed_name.to_ascii_lowercase();
    let val = value.trim();
    let Some(existing) = headers.get_mut(&key) else {
        headers.insert(key, val.to_owned());
        return Ok(());
    };
    if key == "content-length" {
        if existing != val {
            return Err(bad_request("conflicting content-length"));
        }
        return Ok(());
    }
    existing.push_str(if key == "cookie" { "; " } else { ", " });
    existing.push_str(val);
    Ok(())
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
