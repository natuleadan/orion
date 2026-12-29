//! Request-line, header-section, and trailer parsing helpers for [`super::H1Decoder`].

use super::{BodyMode, H1DecodeError, H1Limits, H1RequestHead};

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum ConnectionDirective {
    #[default]
    Unspecified,
    KeepAlive,
    Close,
}

#[derive(Default)]
struct HeadFraming {
    content_length: Option<usize>,
    chunked: bool,
    has_host: bool,
    expect_continue: bool,
    connection: ConnectionDirective,
}

pub(super) fn parse_head(
    raw: &[u8],
    limits: &H1Limits,
) -> Result<(H1RequestHead, BodyMode, bool), H1DecodeError> {
    let text = core::str::from_utf8(raw).map_err(|_e| H1DecodeError::InvalidRequestLine)?;
    let mut lines = text.split("\r\n");
    let req_line = lines.next().ok_or(H1DecodeError::InvalidRequestLine)?;
    let mut parts = req_line.split(' ');
    let method = parts.next().ok_or(H1DecodeError::InvalidRequestLine)?;
    let target = parts.next().ok_or(H1DecodeError::InvalidRequestLine)?;
    let version = parts.next().ok_or(H1DecodeError::InvalidRequestLine)?;
    if parts.next().is_some()
        || method.is_empty()
        || !method.bytes().all(is_token_char)
        || target.is_empty()
        || target.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(H1DecodeError::InvalidRequestLine);
    }
    let minor_version = match version {
        "HTTP/1.1" => 1_u8,
        "HTTP/1.0" => 0_u8,
        _ => return Err(H1DecodeError::InvalidRequestLine),
    };

    let (headers, framing) = collect_request_headers(lines, limits.max_headers)?;
    if minor_version == 1 && !framing.has_host {
        return Err(H1DecodeError::MissingHost);
    }
    if framing.chunked && framing.content_length.is_some() {
        return Err(H1DecodeError::SmugglingRejected);
    }
    let mode = if framing.chunked {
        BodyMode::ChunkSize
    } else if let Some(len) = framing.content_length {
        if len > limits.max_body_bytes {
            return Err(H1DecodeError::BodyLimitExceeded);
        }
        if len == 0 {
            BodyMode::None
        } else {
            BodyMode::Fixed(len)
        }
    } else {
        BodyMode::None
    };

    let keep_alive = match framing.connection {
        ConnectionDirective::Close => false,
        ConnectionDirective::KeepAlive => true,
        ConnectionDirective::Unspecified => minor_version == 1,
    };

    Ok((
        H1RequestHead {
            method: String::from(method),
            target: String::from(target),
            minor_version,
            headers,
            keep_alive,
        },
        mode,
        framing.expect_continue,
    ))
}

fn collect_request_headers<'a>(
    lines: impl Iterator<Item = &'a str>,
    max_headers: usize,
) -> Result<(Vec<(String, String)>, HeadFraming), H1DecodeError> {
    let mut headers = Vec::new();
    let mut framing = HeadFraming::default();

    for line in lines {
        if headers.len() >= max_headers {
            return Err(H1DecodeError::HeadLimitExceeded);
        }
        let (name, value) = parse_header_line(line)?;
        if name.eq_ignore_ascii_case("host") {
            if framing.has_host {
                return Err(H1DecodeError::SmugglingRejected);
            }
            framing.has_host = true;
        } else if name.eq_ignore_ascii_case("content-length") {
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(H1DecodeError::InvalidHeader);
            }
            let parsed = value
                .parse::<usize>()
                .map_err(|_e| H1DecodeError::BodyLimitExceeded)?;
            if let Some(prev) = framing.content_length
                && prev != parsed
            {
                return Err(H1DecodeError::SmugglingRejected);
            }
            framing.content_length = Some(parsed);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if value.eq_ignore_ascii_case("chunked") {
                framing.chunked = true;
            } else {
                return Err(H1DecodeError::UnsupportedTransferEncoding);
            }
        } else if name.eq_ignore_ascii_case("expect")
            && value.eq_ignore_ascii_case("100-continue")
        {
            framing.expect_continue = true;
        } else if name.eq_ignore_ascii_case("connection") {
            for tok in value.split(',').map(str::trim) {
                if tok.eq_ignore_ascii_case("close") {
                    framing.connection = ConnectionDirective::Close;
                } else if tok.eq_ignore_ascii_case("keep-alive")
                    && framing.connection != ConnectionDirective::Close
                {
                    framing.connection = ConnectionDirective::KeepAlive;
                }
            }
        }
        headers.push((name, value));
    }
    Ok((headers, framing))
}

pub(super) fn parse_header_lines(
    raw: &[u8],
    max_headers: usize,
) -> Result<Vec<(String, String)>, H1DecodeError> {
    let text = core::str::from_utf8(raw).map_err(|_e| H1DecodeError::InvalidHeader)?;
    let mut out = Vec::new();
    for line in text.split("\r\n") {
        if line.is_empty() {
            continue;
        }
        if out.len() >= max_headers {
            return Err(H1DecodeError::HeadLimitExceeded);
        }
        out.push(parse_header_line(line)?);
    }
    Ok(out)
}

fn parse_header_line(line: &str) -> Result<(String, String), H1DecodeError> {
    let Some((name, val)) = line.split_once(':') else {
        return Err(H1DecodeError::InvalidHeader);
    };
    if name.is_empty() || !name.bytes().all(is_token_char) {
        return Err(H1DecodeError::InvalidHeader);
    }
    let trimmed = val.trim_matches(|c| c == ' ' || c == '\t');
    if trimmed
        .bytes()
        .any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
    {
        return Err(H1DecodeError::InvalidHeader);
    }
    Ok((String::from(name), String::from(trimmed)))
}

const fn is_token_char(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.'
        | b'^' | b'_' | b'`' | b'|' | b'~'
        | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z'
    )
}
