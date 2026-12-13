//! Pinned-address bounded HTTP fetching for the outbound client.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

use orion_codec::GzipStreamDecoder;
use orion_contracts::{DomainError, ErrorKind};
use orion_security::HeaderSanitize;

use crate::client::{ClientTarget, OutboundHttpClient};

impl OutboundHttpClient {
 /// Performs a bounded plain-HTTP `GET`, validating every resolved address before connecting.
 ///
 /// The verified [`SocketAddr`] is pinned for the connection while `Host` carries the original
 /// authority, preventing DNS rebinding between validation and connect. HTTPS is delegated to
 /// the trusted proxy by default; TLS pinning stays available through [`Self::verify_spki`].
 /// Callers on an async runtime must run this blocking call via `spawn_blocking`.
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] on rejected targets, resolution/connect failures, invalid status,
 /// or an oversized response body.
    pub fn fetch(
        &self,
        target: &ClientTarget,
        max_response_bytes: u64,
        timeout_ms: u64,
    ) -> Result<Vec<u8>, DomainError> {
        self.request_pinned(target, "GET", &[], &[], max_response_bytes, timeout_ms)
    }

    /// Performs a bounded plain-HTTP request with a declared verb,
    /// body, and headers under the same SSRF/status/size guards as
    /// [`Self::fetch`].
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] on undeclared verbs, rejected targets,
    /// resolution/connect failures, invalid status, or oversized bodies.
    pub fn fetch_method(
        &self,
        target: &ClientTarget,
        verb: &str,
        body: &[u8],
        headers: &[(String, String)],
        max_response_bytes: u64,
        timeout_ms: u64,
    ) -> Result<Vec<u8>, DomainError> {
        let verb = crate::request_descriptor::OutboundVerb::parse(verb)?;
        self.request_pinned(target, verb.as_str(), body, headers, max_response_bytes, timeout_ms)
    }

    /// Performs a bounded HTTP request over a local Unix domain socket when
    /// [`Self::allow_unix_sockets`] is enabled.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if Unix sockets are disallowed, inputs are unsafe,
    /// the socket exchange fails, or the response is rejected.
    #[expect(clippy::too_many_arguments, reason = "explicit UDS request path preserves OutboundHttpClient parameter style")]
    pub fn fetch_unix_method(
        &self,
        socket_path: &std::path::Path,
        verb: &str,
        request_path: &str,
        body: &[u8],
        headers: &[(String, String)],
        max_response_bytes: u64,
        timeout_ms: u64,
    ) -> Result<Vec<u8>, DomainError> {
        let target = ClientTarget::Unix(socket_path.to_path_buf());
        self.validate_target(&target)?;
        let verb = crate::request_descriptor::OutboundVerb::parse(verb)?;
        if !request_path.starts_with('/')
            || request_path
                .bytes()
                .any(|b| b <= 0x20 || b >= 0x7f || b == b'#')
        {
            return Err(Self::error(
                ErrorKind::InvalidInput,
                "FACADE_INVALID_URL",
                "unix request path must be ASCII starting with '/' without controls or fragments",
            ));
        }
        let wire = Self::build_wire_request(verb.as_str(), "localhost", request_path, body, headers)?;
        let max_header_bytes: usize = 16_384;
        let body_cap = usize::try_from(max_response_bytes).unwrap_or(usize::MAX);
        let total_cap = max_header_bytes.saturating_add(body_cap);
        let timeout = Duration::from_millis(timeout_ms);
        let received = crate::client_fetch_io::unix_roundtrip(socket_path, &wire, timeout, total_cap)?;
        Self::finalize_response(&received, max_header_bytes, body_cap)
    }

    fn build_wire_request(
        verb: &str,
        authority: &str,
        path: &str,
        body: &[u8],
        headers: &[(String, String)],
    ) -> Result<Vec<u8>, DomainError> {
        if headers.iter().any(|(name, value)| {
            !valid_header_name(name)
                || !valid_header_value(value)
                || name.eq_ignore_ascii_case("host")
                || name.eq_ignore_ascii_case("transfer-encoding")
        }) {
            return Err(Self::error(
                ErrorKind::InvalidInput,
                "FACADE_HEADER_INVALID",
                "outbound header is not permitted or not a safe header value",
            ));
        }
        let mut declared_lengths = headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("content-length"));
        if let Some((_, declared)) = declared_lengths.next() {
            let mismatch = declared_lengths.next().is_some()
                || declared.trim().parse::<usize>() != Ok(body.len());
            if mismatch {
                return Err(Self::error(
                    ErrorKind::InvalidInput,
                    "FACADE_HEADER_INVALID",
                    "declared content-length does not match the body",
                ));
            }
        }
        let mut head = format!(
            "{verb} {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\nAccept: */*\r\n"
        );
        for (name, value) in headers {
            head.push_str(name);
            head.push_str(": ");
            head.push_str(value);
            head.push_str("\r\n");
        }
        let declared_length =
            headers.iter().any(|(name, _)| name.eq_ignore_ascii_case("content-length"));
        if !declared_length && (!body.is_empty() || verb != "GET") {
            let _ = core::fmt::Write::write_fmt(
                &mut head,
                core::format_args!("Content-Length: {}\r\n", body.len()),
            );
        }
        head.push_str("\r\n");
        let mut wire = head.into_bytes();
        wire.extend_from_slice(body);
        Ok(wire)
    }

    fn request_pinned(
        &self,
        target: &ClientTarget,
        verb: &str,
        body: &[u8],
        headers: &[(String, String)],
        max_response_bytes: u64,
        timeout_ms: u64,
    ) -> Result<Vec<u8>, DomainError> {
        if let ClientTarget::Unix(socket_path) = target {
            return self.fetch_unix_method(
                socket_path,
                verb,
                "/",
                body,
                headers,
                max_response_bytes,
                timeout_ms,
            );
        }
        self.validate_target(target)?;
        let ClientTarget::Url(url) = target else {
            return Err(Self::error(
                ErrorKind::InvalidInput,
                "FACADE_UNSUPPORTED_FETCH",
                "unix sockets require a dedicated transport",
            ));
        };
        let (scheme, authority, path) = Self::split_target(url)?;
        let ca_pem = self.tls.ca_pem.as_deref();
        if scheme == OutboundScheme::Https && (ca_pem.is_none() || !https_available()) {
            return Err(Self::error(
                ErrorKind::Forbidden,
                "FACADE_TLS_DELEGATED",
                "tls transport requires a configured ca bundle or a trusted proxy",
            ));
        }
        let addresses: Vec<SocketAddr> = dial_authority(&authority, scheme).to_socket_addrs().map_err(|_e| {
            Self::error(ErrorKind::Unavailable, "FACADE_DNS_FAILED", "outbound resolution failed")
        })?.collect();
        if addresses.is_empty() {
            return Err(Self::error(
                ErrorKind::Unavailable,
                "FACADE_DNS_EMPTY",
                "outbound resolution returned no addresses",
            ));
        }
        self.validate_addresses(&addresses)?;
        let wire = Self::build_wire_request(verb, &authority, &path, body, headers)?;
        let timeout = Duration::from_millis(timeout_ms);
        let max_header_bytes: usize = 16_384;
        let body_cap = usize::try_from(max_response_bytes).unwrap_or(usize::MAX);
        let total_cap = max_header_bytes.saturating_add(body_cap);
        let mut received: Vec<u8> = Vec::new();
        if scheme == OutboundScheme::Https {
            let sni = authority_host(&authority);
            received = crate::client_fetch_io::https_roundtrip_pinned(
                addresses[0],
                &sni,
                ca_pem,
                self.tls.spki_pins.as_ref(),
                timeout,
                &wire,
                total_cap,
            )?;
        } else {
            let mut stream = TcpStream::connect_timeout(&addresses[0], timeout).map_err(|_e| {
                Self::error(ErrorKind::Unavailable, "FACADE_CONNECT_FAILED", "outbound connect failed")
            })?;
            let _ = stream.set_read_timeout(Some(timeout));
            let _ = stream.set_write_timeout(Some(timeout));
            stream.write_all(&wire).map_err(|_e| {
                Self::error(ErrorKind::Unavailable, "FACADE_WRITE_FAILED", "outbound request failed")
            })?;
            let probe_cap = total_cap.saturating_add(1);
            let mut chunk = [0_u8; 8_192];
            while received.len() < probe_cap {
                let cap = (probe_cap - received.len()).min(chunk.len());
                let read = stream.read(&mut chunk[..cap]).map_err(|_e| {
                    Self::error(ErrorKind::Unavailable, "FACADE_READ_FAILED", "outbound response failed")
                })?;
                if read == 0 {
                    break;
                }
                received.extend_from_slice(&chunk[..read]);
            }
        }
        Self::finalize_response(&received, max_header_bytes, body_cap)
    }

    fn finalize_response(
        received: &[u8],
        max_header_bytes: usize,
        body_cap: usize,
    ) -> Result<Vec<u8>, DomainError> {
        let Some(split) = received
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
        else {
            if received.len() > max_header_bytes {
                return Err(Self::error(
                    ErrorKind::InvalidInput,
                    "FACADE_HEADER_TOO_LARGE",
                    "outbound response headers exceed cap",
                ));
            }
            return Err(Self::error(
                ErrorKind::InvalidInput,
                "FACADE_MALFORMED_RESPONSE",
                "missing header terminator",
            ));
        };
        if split > max_header_bytes {
            return Err(Self::error(
                ErrorKind::InvalidInput,
                "FACADE_HEADER_TOO_LARGE",
                "outbound response headers exceed cap",
            ));
        }
        let head = String::from_utf8_lossy(&received[..split]);
        let body = &received[split + 4..];
        crate::client_fetch_io::validate_body_framing(&head, body)?;
        let status = head
            .split_whitespace()
            .nth(1)
            .ok_or_else(|| {
                Self::error(ErrorKind::InvalidInput, "FACADE_MALFORMED_STATUS", "missing status code")
            })?
            .parse::<u16>()
            .map_err(|_e| {
                Self::error(ErrorKind::InvalidInput, "FACADE_MALFORMED_STATUS", "invalid status code")
            })?;
        if (300..400).contains(&status) {
            if let Some(location) = Self::header_value(&head, "location") {
                if HeaderSanitize::validate_location(location).is_err() {
                    return Err(Self::error(
                        ErrorKind::Forbidden,
                        "FACADE_LOCATION_UNSAFE",
                        "outbound Location header rejected by sanitizer",
                    ));
                }
            }
            return Err(Self::error(
                ErrorKind::Forbidden,
                "FACADE_REDIRECT_BLOCKED",
                "outbound redirect rejected by no-follow policy",
            ));
        }
        if status != 200 {
            return Err(Self::error(
                ErrorKind::Unavailable,
                "FACADE_HTTP_STATUS",
                "outbound response status is not 200",
            ));
        }
        Self::decode_response(&head, &received[split + 4..], body_cap)
    }

    pub(crate) fn header_value<'a>(head: &'a str, name: &str) -> Option<&'a str> {
        head.lines()
            .skip(1)
            .filter_map(|line| line.split_once(':'))
            .find(|(key, _)| key.trim().eq_ignore_ascii_case(name))
            .map(|(_, value)| value.trim())
    }

    fn decode_response(head: &str, body: &[u8], cap: usize) -> Result<Vec<u8>, DomainError> {
        let content_type = Self::header_value(head, "content-type")
            .unwrap_or("application/octet-stream");
        if content_type.is_empty()
            || content_type.len() > 128
            || content_type.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
        {
            return Err(Self::error(
                ErrorKind::InvalidInput,
                "FACADE_CONTENT_TYPE_INVALID",
                "outbound content-type header is invalid",
            ));
        }
        let mime = content_type
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        if mime == "text/html" {
            return Err(Self::error(
                ErrorKind::Forbidden,
                "FACADE_CONTENT_TYPE_REJECTED",
                "outbound html response rejected",
            ));
        }
        if Self::header_value(head, "content-encoding")
            .is_some_and(|value| value.to_ascii_lowercase().contains("gzip"))
        {
            let input_cap = cap.saturating_add(16_384);
            let mut decoder = GzipStreamDecoder::new(input_cap, 8);
            decoder.push(body).map_err(|_e| {
                Self::error(
                    ErrorKind::InvalidInput,
                    "FACADE_GZIP_REJECTED",
                    "outbound gzip input exceeds cap",
                )
            })?;
            let plain = decoder.finish().map_err(|_e| {
                Self::error(
                    ErrorKind::InvalidInput,
                    "FACADE_GZIP_BOMB",
                    "outbound gzip anti-bomb limit exceeded",
                )
            })?;
            if plain.len() > cap {
                return Err(Self::error(
                    ErrorKind::InvalidInput,
                    "FACADE_RESPONSE_TOO_LARGE",
                    "outbound response exceeds cap",
                ));
            }
            return Ok(plain);
        }
        if body.len() > cap {
            return Err(Self::error(
                ErrorKind::InvalidInput,
                "FACADE_RESPONSE_TOO_LARGE",
                "outbound response exceeds cap",
            ));
        }
        Ok(body.to_vec())
    }

    pub(crate) fn split_url(url: &str) -> Result<(String, String), DomainError> {
        if url.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(Self::error(
                ErrorKind::InvalidInput,
                "FACADE_CRLF_REJECTED",
                "control characters are forbidden in outbound urls",
            ));
        }
        let (scheme, rest) = url.split_once("://").ok_or_else(|| {
            Self::error(ErrorKind::InvalidInput, "FACADE_INVALID_URL", "missing url scheme")
        })?;
        if !scheme.eq_ignore_ascii_case("http") {
            return Err(Self::error(
                ErrorKind::Forbidden,
                "FACADE_TLS_DELEGATED",
                "tls transport is delegated to the trusted proxy",
            ));
        }
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(authority_end);
        if authority.is_empty() || authority.contains('@') {
            return Err(Self::error(
                ErrorKind::InvalidInput,
                "FACADE_INVALID_AUTHORITY",
                "invalid outbound authority",
            ));
        }
        let tail_no_frag = tail.split_once('#').map_or(tail, |(before, _)| before);
        let path = if tail_no_frag.starts_with('/') {
            tail_no_frag.to_owned()
        } else {
            format!("/{tail_no_frag}")
        };
        Ok((authority.to_owned(), path))
    }

    /// Splits an `http`/`https` target, reporting which scheme was declared.
    pub(crate) fn split_target(url: &str) -> Result<(OutboundScheme, String, String), DomainError> {
        if let Some((scheme, rest)) = url.split_once("://")
            && scheme.eq_ignore_ascii_case("https")
        {
            let (authority, path) = Self::split_url(&format!("http://{rest}"))?;
            return Ok((OutboundScheme::Https, authority, path));
        }
        let (authority, path) = Self::split_url(url)?;
        Ok((OutboundScheme::Http, authority, path))
    }
}

/// Transport scheme declared by an outbound target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OutboundScheme {
    Http,
    Https,
}

/// Appends the scheme default port when the authority carries none.
fn dial_authority(authority: &str, scheme: OutboundScheme) -> String {
    let has_port = authority
        .rsplit_once(':')
        .is_some_and(|(_, tail)| !tail.is_empty() && tail.bytes().all(|byte| byte.is_ascii_digit()));
    match (has_port, scheme) {
        (false, OutboundScheme::Https) => format!("{authority}:443"),
        _ => authority.to_owned(),
    }
}

/// Host part of an authority (no port, no IPv6 brackets) used for TLS name checks.
fn authority_host(authority: &str) -> String {
    let host = match authority.rsplit_once(':') {
        Some((head, tail)) if tail.bytes().all(|byte| byte.is_ascii_digit()) && !head.ends_with(':') => head,
        _ => authority,
    };
    host.trim_start_matches('[').trim_end_matches(']').to_owned()
}

const fn https_available() -> bool {
    cfg!(all(feature = "rest", feature = "tls"))
}

pub(crate) fn valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~')
        })
}

pub(crate) fn valid_header_value(value: &str) -> bool {
    !value.is_empty()
        && value == value.trim()
        && value.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
}
