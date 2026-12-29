//! Bounded HTTP/3 stream framing and response helpers (`feature = "http3"`).

use std::collections::BTreeMap;
use std::time::Duration;

use bytes::{Buf, Bytes};
use http::header::{HeaderName, HeaderValue};
use http::{HeaderMap, Request, Response, StatusCode};
use orion_contracts::{DomainError, ErrorKind};

/// Type alias for an HTTP/3 request head.
pub type HttpHeadRequest = Request<()>;

/// Type alias for an HTTP/3 server request stream.
pub type H3Stream<S> = h3::server::RequestStream<S, Bytes>;

/// Trait alias for HTTP/3 stream sending.
pub trait H3SendStream: h3::quic::SendStream<Bytes> {}
impl<T: h3::quic::SendStream<Bytes>> H3SendStream for T {}

/// Trait alias for bidirectional HTTP/3 stream reading and writing.
pub trait H3RecvSendStream: h3::quic::RecvStream + h3::quic::SendStream<Bytes> {}
impl<T: h3::quic::RecvStream + h3::quic::SendStream<Bytes>> H3RecvSendStream for T {}

/// Extracts path and optional query from an HTTP/3 request head.
#[must_use]
pub fn request_path_and_query(req: &Request<()>) -> String {
    req.uri()
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str)
        .to_owned()
}

/// Decoded HTTP/3 request payload extracted from an incoming `h3` stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct H3IncomingRequest {
    /// HTTP method token.
    pub method: String,
    /// Request path and optional query string.
    pub path: String,
    /// Lowercased request headers with RFC 9113/9114 `cookie` folding (`"; "`).
    pub headers: BTreeMap<String, String>,
    /// Bounded request body bytes.
    pub body: Vec<u8>,
    /// Estimated QPACK header section size in bytes.
    pub raw_header_bytes: usize,
}

/// Failure while reading or validating an incoming HTTP/3 request stream.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum H3StreamError {
    /// Header section exceeded QPACK size limits (`431`).
    HeaderTooLarge,
    /// Request body exceeded configured byte limits (`413`).
    BodyTooLarge,
    /// Request body timed out before completion (`408`).
    BodyTimeout,
    /// Underlying QUIC/HTTP/3 transport failure.
    Transport(DomainError),
}

/// Decodes an HTTP/3 `HeaderMap` preserving UTF-8 bytes and folding repeated headers.
#[must_use]
pub fn decode_h3_headers(headers: &HeaderMap) -> (BTreeMap<String, String>, usize) {
    let mut out = BTreeMap::new();
    let mut raw_bytes = 0usize;
    for (name, value) in headers {
        let key = name.as_str().to_ascii_lowercase();
        raw_bytes = raw_bytes.saturating_add(key.len() + value.as_bytes().len() + 32);
        let val = String::from_utf8_lossy(value.as_bytes()).into_owned();
        let sep = if key == "cookie" { "; " } else { ", " };
        out.entry(key)
            .and_modify(|existing: &mut String| {
                existing.push_str(sep);
                existing.push_str(&val);
            })
            .or_insert(val);
    }
    (out, raw_bytes)
}

/// Reads an HTTP/3 request body from `stream` enforcing QPACK header and body caps.
///
/// # Errors
/// Returns [`H3StreamError`] when headers exceed `max_header_bytes`, body exceeds
/// `max_body_bytes`, reading exceeds `read_body_ms`, or the QUIC stream fails.
pub async fn read_h3_request<S>(
    stream: &mut h3::server::RequestStream<S, Bytes>,
    req: &Request<()>,
    max_header_bytes: usize,
    max_body_bytes: usize,
    read_body_ms: u64,
) -> Result<H3IncomingRequest, H3StreamError>
where
    S: h3::quic::RecvStream,
{
    let (headers, raw_header_bytes) = decode_h3_headers(req.headers());
    if raw_header_bytes > max_header_bytes {
        return Err(H3StreamError::HeaderTooLarge);
    }
    let method = req.method().as_str().to_owned();
    let path = req
        .uri()
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str)
        .to_owned();
    let mut body = Vec::new();
    let collect = async {
        while let Some(mut chunk) = stream.recv_data().await.map_err(|_e| {
            H3StreamError::Transport(DomainError::new(
                ErrorKind::Unavailable,
                "ORION_H3_RECV_BODY",
                "failed to receive HTTP/3 request body",
            ))
        })? {
            if body.len().saturating_add(chunk.remaining()) > max_body_bytes {
                return Err(H3StreamError::BodyTooLarge);
            }
            while chunk.has_remaining() {
                let slice = chunk.chunk();
                body.extend_from_slice(slice);
                chunk.advance(slice.len());
            }
        }
        Ok(())
    };
    match tokio::time::timeout(Duration::from_millis(read_body_ms.max(1)), collect).await {
        Ok(Ok(())) => Ok(H3IncomingRequest {
            method,
            path,
            headers,
            body,
            raw_header_bytes,
        }),
        Ok(Err(err)) => Err(err),
        Err(_) => Err(H3StreamError::BodyTimeout),
    }
}

/// Sends an HTTP/3 response status, headers, and body on `stream` and finishes it.
///
/// # Errors
/// Returns [`DomainError`] if building or transmitting the HTTP/3 response fails.
const fn status_forbids_body(status: u16) -> bool {
    status == 204 || status == 304 || (status >= 100 && status < 200)
}

fn build_h3_response(
    status: u16,
    headers: &BTreeMap<String, String>,
) -> Result<(Response<()>, bool), DomainError> {
    if status == 101 {
        return Err(DomainError::new(
            ErrorKind::InvalidInput,
            "ORION_H3_STATUS_101",
            "status 101 Switching Protocols is forbidden in HTTP/3",
        ));
    }
    let forbids_body = status_forbids_body(status);
    let status_code = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut builder = Response::builder().status(status_code);
    for (name, value) in headers {
        if forbids_body
            && (name.eq_ignore_ascii_case("content-type")
                || name.eq_ignore_ascii_case("content-length")
                || name.eq_ignore_ascii_case("transfer-encoding"))
        {
            continue;
        }
        if name.eq_ignore_ascii_case("set-cookie") {
            for cookie in value.split('\n').filter(|part| !part.is_empty()) {
                if let Ok(hval) = HeaderValue::from_str(cookie) {
                    builder = builder.header(HeaderName::from_static("set-cookie"), hval);
                }
            }
            continue;
        }
        if let (Ok(hname), Ok(hval)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            builder = builder.header(hname, hval);
        }
    }
    let resp = builder.body(()).map_err(|_e| {
        DomainError::new(
            ErrorKind::Internal,
            "ORION_H3_RESPONSE_BUILD",
            "failed to build HTTP/3 response",
        )
    })?;
    Ok((resp, forbids_body))
}

/// Sends an HTTP/3 response head and optional body bytes on `stream`.
///
/// # Errors
///
/// Returns [`DomainError`] if building or writing the HTTP/3 response fails.
pub async fn send_h3_response<S>(
    stream: &mut h3::server::RequestStream<S, Bytes>,
    status: u16,
    headers: &BTreeMap<String, String>,
    body: &[u8],
) -> Result<(), DomainError>
where
    S: h3::quic::SendStream<Bytes>,
{
    let (resp, forbids_body) = build_h3_response(status, headers)?;
    stream.send_response(resp).await.map_err(|_e| {
        DomainError::new(
            ErrorKind::Unavailable,
            "ORION_H3_SEND_RESPONSE",
            "failed to send HTTP/3 response headers",
        )
    })?;
    if !forbids_body && !body.is_empty() {
        stream
            .send_data(Bytes::copy_from_slice(body))
            .await
            .map_err(|_e| {
                DomainError::new(
                    ErrorKind::Unavailable,
                    "ORION_H3_SEND_BODY",
                    "failed to send HTTP/3 response body",
                )
            })?;
    }
    stream.finish().await.map_err(|_e| {
        DomainError::new(
            ErrorKind::Unavailable,
            "ORION_H3_FINISH",
            "failed to finish HTTP/3 response stream",
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_h3_headers_folds_cookies_and_preserves_utf8_bytes() {
        let mut map = HeaderMap::new();
        map.append("cookie", HeaderValue::from_static("a=1"));
        map.append("cookie", HeaderValue::from_static("b=2"));
        map.append("x-custom", HeaderValue::from_static("one"));
        map.append("x-custom", HeaderValue::from_static("two"));
        map.append("x-bidi", HeaderValue::from_bytes("a\u{202e}b".as_bytes()).expect("bidi header"));

        let (decoded, size) = decode_h3_headers(&map);
        assert_eq!(decoded.get("cookie").map(String::as_str), Some("a=1; b=2"), "cookies must fold with '; '");
        assert_eq!(decoded.get("x-custom").map(String::as_str), Some("one, two"), "generic headers fold with ', '");
        assert_eq!(decoded.get("x-bidi").map(String::as_str), Some("a\u{202e}b"), "UTF-8 bytes preserved");
        assert!(size >= 5 * 32, "header size includes RFC field overhead");
    }
}

#[cfg(test)]
mod response_header_tests {
    use std::collections::BTreeMap;

    use super::build_h3_response;

    #[test]
    fn h3_response_splits_set_cookies_and_strips_204_headers() {
        let headers = BTreeMap::from([(
            String::from("set-cookie"),
            String::from("a=1; Path=/\nb=2; HttpOnly"),
        )]);
        let (resp, forbids_body) = build_h3_response(201, &headers).expect("201");
        assert!(!forbids_body);
        let cookies: Vec<&str> = resp
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert_eq!(cookies, vec!["a=1; Path=/", "b=2; HttpOnly"]);

        let headers_204 = BTreeMap::from([
            (String::from("content-type"), String::from("application/json")),
            (String::from("content-length"), String::from("10")),
        ]);
        let (resp_204, forbids_204) = build_h3_response(204, &headers_204).expect("204");
        assert!(forbids_204);
        assert!(resp_204.headers().get("content-type").is_none());
        assert!(resp_204.headers().get("content-length").is_none());
    }
}
