//! Bounded opt-in newline-delimited JSON-RPC transport over `BufRead`/`Write` (`mcp-stdio`).

use std::io::{self, BufRead, Write};

use orion_codec::jsonrpc::{
    ERR_INVALID_REQUEST, JsonRpcLimits, RpcError, RpcId, RpcIncoming, RpcMessage, RpcResponse,
    encode_batch_responses, encode_response, parse_incoming,
};

/// Default maximum byte length accepted for a single NDJSON stdio line (1 MiB).
pub const DEFAULT_MAX_STDIO_LINE_BYTES: usize = 1_048_576;

/// Drives newline-delimited JSON-RPC 2.0 requests from `reader` into `writer`.
///
/// Blank lines are ignored; notifications emit no output line; lines exceeding
/// `max_line_bytes` yield a `-32600` error response without unbounded allocation.
///
/// # Errors
///
/// Propagates underlying I/O errors from `reader` or `writer`.
pub fn serve_stdio_ndjson<R, W, F>(
    mut reader: R,
    mut writer: W,
    max_line_bytes: usize,
    mut dispatch: F,
) -> io::Result<usize>
where
    R: BufRead,
    W: Write,
    F: FnMut(&str, Option<&orion_codec::JsonValue>) -> Result<orion_codec::JsonValue, RpcError>,
{
    let cap = max_line_bytes.max(64);
    let limits = JsonRpcLimits {
        max_bytes: cap,
        ..JsonRpcLimits::default()
    };
    let mut handled = 0_usize;
    let mut line_buf = Vec::new();

    loop {
        line_buf.clear();
        let bytes_read = read_bounded_line(&mut reader, &mut line_buf, cap)?;
        if bytes_read == 0 {
            break;
        }
        let oversized = line_buf.len() > cap;
        if oversized {
            if let Ok(err_wire) = encode_response(&RpcResponse::err(
                RpcId::Null,
                RpcError::new(ERR_INVALID_REQUEST, "stdio line exceeds maximum byte limit"),
            )) {
                writeln!(writer, "{err_wire}")?;
                writer.flush()?;
            }
            handled += 1;
            continue;
        }
        let Ok(text) = core::str::from_utf8(&line_buf) else {
            if let Ok(err_wire) = encode_response(&RpcResponse::err(
                RpcId::Null,
                RpcError::new(ERR_INVALID_REQUEST, "stdio line is not valid UTF-8"),
            )) {
                writeln!(writer, "{err_wire}")?;
                writer.flush()?;
            }
            handled += 1;
            continue;
        };
        let trimmed = text.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(reply) = handle_line(trimmed, limits, &mut dispatch) {
            writeln!(writer, "{reply}")?;
            writer.flush()?;
        }
        handled += 1;
    }
    Ok(handled)
}

fn handle_line<F>(line: &str, limits: JsonRpcLimits, dispatch: &mut F) -> Option<String>
where
    F: FnMut(&str, Option<&orion_codec::JsonValue>) -> Result<orion_codec::JsonValue, RpcError>,
{
    match parse_incoming(line, limits) {
        RpcIncoming::Single(msg) => dispatch_message(msg, dispatch).and_then(|r| encode_response(&r).ok()),
        RpcIncoming::Batch(items) => {
            let mut replies = Vec::with_capacity(items.len());
            for item in items {
                if let Some(resp) = dispatch_message(item, dispatch) {
                    replies.push(resp);
                }
            }
            if replies.is_empty() {
                None
            } else {
                encode_batch_responses(&replies).ok()
            }
        }
        _ => None,
    }
}

fn dispatch_message<F>(msg: RpcMessage, dispatch: &mut F) -> Option<RpcResponse>
where
    F: FnMut(&str, Option<&orion_codec::JsonValue>) -> Result<orion_codec::JsonValue, RpcError>,
{
    match msg {
        RpcMessage::Request(req) => match dispatch(&req.method, req.params.as_ref()) {
            Ok(val) => Some(RpcResponse::ok(req.id, val)),
            Err(err) => Some(RpcResponse::err(req.id, err)),
        },
        RpcMessage::Notification(notif) => {
            let _ = dispatch(&notif.method, notif.params.as_ref());
            None
        }
        RpcMessage::Invalid(err) => Some(RpcResponse::err(RpcId::Null, err)),
        _ => None,
    }
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> io::Result<usize> {
    let mut total = 0_usize;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(total);
        }
        let newline_pos = available.iter().position(|&b| b == b'\n');
        let consume_len = newline_pos.map_or(available.len(), |pos| pos + 1);
        let payload_len = newline_pos.unwrap_or(available.len());
        let keep_room = max_bytes.saturating_add(1).saturating_sub(buf.len());
        let copy_len = payload_len.min(keep_room);
        buf.extend_from_slice(&available[..copy_len]);
        reader.consume(consume_len);
        total = total.saturating_add(consume_len);
        if newline_pos.is_some() {
            return Ok(total);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use orion_codec::JsonValue;
    use super::serve_stdio_ndjson;
    use crate::mcp_protocol::render_server_discover;

    #[test]
    fn stdio_transport_handles_requests_suppresses_notifications_and_caps_lines() {
        let input = concat!(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"server/discover\"}\n",
            "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/ping\"}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"oversized-payload-exceeding-limit\"}\n",
        );
        let mut out = Vec::new();
        let count = serve_stdio_ndjson(Cursor::new(input.as_bytes()), &mut out, 64, |method, _| {
            if method == "server/discover" {
                Ok(render_server_discover("orion-test", 1))
            } else {
                Ok(JsonValue::Null)
            }
        })
        .expect("stdio serve");
        assert_eq!(count, 3);
        let rendered = String::from_utf8(out).expect("utf8");
        let lines: Vec<&str> = rendered.lines().collect();
        assert_eq!(lines.len(), 2, "notification suppressed, oversized line emits error");
        assert!(lines[0].contains("\"protocolVersions\""));
        assert!(lines[1].contains("-32600"));
    }
}
