//! Response parsing and body decoding for one pinned exchange
//! (see `super`): head parsing, framing validation, gzip decoding,
//! and the HTML-content policy of the historical fetch path.

use orion_contracts::{DomainError, ErrorKind};
use orion_codec::GzipStreamDecoder;

use super::{OutboundHttpClient, RawExchange, exchange_header};

/// Whether decoded bodies may carry an HTML content type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HtmlPolicy {
    /// Reject `text/html` bodies (historical fetch policy).
    Reject,
    /// Return HTML bodies as-is (response-object policy).
    Allow,
}

impl OutboundHttpClient {
    pub(super) fn parse_raw_exchange(received: &[u8], verb: &str, max_header_bytes: usize, body_cap: usize) -> Result<RawExchange, DomainError> {
        let Some(split) = received.windows(4).position(|window| window == b"\r\n\r\n") else {
            if received.len() > max_header_bytes {
                return Err(Self::error(ErrorKind::InvalidInput, "FACADE_HEADER_TOO_LARGE", "outbound response headers exceed cap"));
            }
            return Err(Self::error(ErrorKind::InvalidInput, "FACADE_MALFORMED_RESPONSE", "missing header terminator"));
        };
        if split > max_header_bytes {
            return Err(Self::error(ErrorKind::InvalidInput, "FACADE_HEADER_TOO_LARGE", "outbound response headers exceed cap"));
        }
        let head = String::from_utf8_lossy(&received[..split]);
        let raw_body = &received[split + 4..];
        let status = head
            .split_whitespace()
            .nth(1)
            .ok_or_else(|| Self::error(ErrorKind::InvalidInput, "FACADE_MALFORMED_STATUS", "missing status code"))?
            .parse::<u16>()
            .map_err(|_e| Self::error(ErrorKind::InvalidInput, "FACADE_MALFORMED_STATUS", "invalid status code"))?;
        crate::client_fetch_io::validate_body_framing(&head, raw_body, verb, status)?;
        let body_owned: Vec<u8> = if verb.eq_ignore_ascii_case("HEAD") || status == 204 || status == 304 {
            Vec::new()
        } else {
            raw_body.to_vec()
        };
        let headers: Vec<(String, String)> = head
            .lines()
            .skip(1)
            .filter_map(|line| line.split_once(':').map(|(name, value)| (name.trim().to_string(), value.trim().to_string())))
            .collect();
        Ok(RawExchange { status, headers, body: body_owned, body_cap })
    }

    pub(super) fn decode_body(headers: &[(String, String)], body: &[u8], cap: usize, html_policy: HtmlPolicy) -> Result<Vec<u8>, DomainError> {
        let content_type = exchange_header(headers, "content-type").unwrap_or("application/octet-stream");
        if content_type.is_empty()
            || content_type.len() > 128
            || content_type.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
        {
            return Err(Self::error(ErrorKind::InvalidInput, "FACADE_CONTENT_TYPE_INVALID", "outbound content-type header is invalid"));
        }
        let mime = content_type.split(';').next().unwrap_or_default().trim().to_ascii_lowercase();
        if html_policy == HtmlPolicy::Reject && mime == "text/html" {
            return Err(Self::error(ErrorKind::Forbidden, "FACADE_CONTENT_TYPE_REJECTED", "outbound html response rejected"));
        }
        if body.is_empty() {
            return Ok(Vec::new());
        }
        if exchange_header(headers, "content-encoding").is_some_and(|value| value.to_ascii_lowercase().contains("gzip")) {
            let input_cap = cap.saturating_add(16_384);
            let mut decoder = GzipStreamDecoder::new(input_cap, 8);
            decoder.push(body).map_err(|_e| {
                Self::error(ErrorKind::InvalidInput, "FACADE_GZIP_REJECTED", "outbound gzip input exceeds cap")
            })?;
            let plain = decoder.finish().map_err(|_e| {
                Self::error(ErrorKind::InvalidInput, "FACADE_GZIP_BOMB", "outbound gzip anti-bomb limit exceeded")
            })?;
            if plain.len() > cap {
                return Err(Self::error(ErrorKind::InvalidInput, "FACADE_RESPONSE_TOO_LARGE", "outbound response exceeds cap"));
            }
            return Ok(plain);
        }
        if body.len() > cap {
            return Err(Self::error(ErrorKind::InvalidInput, "FACADE_RESPONSE_TOO_LARGE", "outbound response exceeds cap"));
        }
        Ok(body.to_vec())
    }
}
