//! Pinned-address bounded HTTP fetching for the outbound client.

#[path = "client_defaults.rs"]
mod defaults_impl;
#[path = "client_decode.rs"]
mod decode_impl;
#[path = "outbound_redirect.rs"]
mod redirect_impl;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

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
        self.request_pinned_policy(target, "GET", &[], &[], max_response_bytes, timeout_ms, MutatorPolicy::Apply)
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
        self.fetch_method_with_mutator_policy(target, verb, body, headers, max_response_bytes, timeout_ms, MutatorPolicy::Apply)
    }

    /// Like [`Self::fetch_method`] with an explicit mutator policy
    /// for retry loops that already applied mutators for this
    /// logical call.
    #[expect(clippy::too_many_arguments, reason = "explicit policy variant of fetch_method")]
    pub(crate) fn fetch_method_with_mutator_policy(
        &self,
        target: &ClientTarget,
        verb: &str,
        body: &[u8],
        headers: &[(String, String)],
        max_response_bytes: u64,
        timeout_ms: u64,
        mutator_policy: MutatorPolicy,
    ) -> Result<Vec<u8>, DomainError> {
        let verb = crate::request_descriptor::OutboundVerb::parse_flexible(verb)?;
        self.request_pinned_policy(target, &verb, body, headers, max_response_bytes, timeout_ms, mutator_policy)
    }

    /// Performs a bounded HTTP request over a local Unix domain socket when
    /// [`Self::allow_unix_sockets`] is enabled. Client defaults,
    /// request mutators, cookie store, and redirects do not apply
    /// on this path.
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
        let verb = crate::request_descriptor::OutboundVerb::parse_flexible(verb)?;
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
        let wire = Self::build_wire_request(&verb, "localhost", request_path, body, headers)?;
        let max_header_bytes: usize = 16_384;
        let body_cap = usize::try_from(max_response_bytes).unwrap_or(usize::MAX);
        let total_cap = max_header_bytes.saturating_add(body_cap);
        let timeout = Duration::from_millis(timeout_ms);
        let received = crate::client_fetch_io::unix_roundtrip(socket_path, &wire, timeout, total_cap)?;
        Self::finalize_response(&received, &verb, max_header_bytes, body_cap)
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

    /// One SSRF-pinned HTTP exchange: resolves, validates and pins
    /// the first address, sends one wire request, and parses the
    /// complete response head and raw body. Status policy and body
    /// decoding belong to the caller.
    pub(crate) fn exchange_once_pinned(
        &self,
        url: &str,
        verb: &str,
        body: &[u8],
        headers: &[(String, String)],
        max_response_bytes: u64,
        timeout_ms: u64,
    ) -> Result<RawExchange, DomainError> {
        let (scheme, authority, path) = Self::split_target(url)?;
        let ca_pem = self.tls.ca_pem.as_deref();
        let client_pair = if scheme == OutboundScheme::Https {
            match (&self.tls.client_cert_pem, &self.tls.client_key_pem) {
                (Some(cert), Some(key)) => Some((cert.as_slice(), key.as_slice())),
                (None, None) => None,
                _ => {
                    return Err(Self::error(
                        ErrorKind::InvalidInput,
                        "FACADE_TLS_CLIENT_CERT_INVALID",
                        "client certificate and key must be configured as a pair",
                    ));
                }
            }
        } else {
            None
        };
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
            received = crate::client_fetch_io::https_roundtrip_pinned_mtls(
                addresses[0],
                &sni,
                ca_pem,
                self.tls.spki_pins.as_ref(),
                client_pair,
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
        Self::parse_raw_exchange(&received, verb, max_header_bytes, body_cap)
    }

    #[expect(clippy::too_many_arguments, reason = "pinned request mirrors fetch_method plus the mutator policy")]
    fn request_pinned_policy(
        &self,
        target: &ClientTarget,
        verb: &str,
        body: &[u8],
        headers: &[(String, String)],
        max_response_bytes: u64,
        timeout_ms: u64,
        mutator_policy: MutatorPolicy,
    ) -> Result<Vec<u8>, DomainError> {
        if let ClientTarget::Unix(socket_path) = target {
            return self.fetch_unix_method(socket_path, verb, "/", body, headers, max_response_bytes, timeout_ms);
        }
        self.validate_target(target)?;
        let ClientTarget::Url(url) = target else {
            return Err(Self::error(ErrorKind::InvalidInput, "FACADE_UNSUPPORTED_FETCH", "unix sockets require a dedicated transport"));
        };
        let exchange = self.pinned_exchange(url, verb, body, headers, max_response_bytes, timeout_ms, mutator_policy)?;
        if (300..400).contains(&exchange.status) {
            if let Some(location) = exchange_header(&exchange.headers, "location")
                && HeaderSanitize::validate_location(location).is_err()
            {
                return Err(Self::error(ErrorKind::Forbidden, "FACADE_LOCATION_UNSAFE", "outbound Location header rejected by sanitizer"));
            }
            return Err(Self::error(ErrorKind::Forbidden, "FACADE_REDIRECT_BLOCKED", "outbound redirect rejected by no-follow policy"));
        }
        if exchange.status != 200 {
            return Err(Self::error(ErrorKind::Unavailable, "FACADE_HTTP_STATUS", "outbound response status is not 200"));
        }
        Self::decode_body(&exchange.headers, &exchange.body, exchange.body_cap, decode_impl::HtmlPolicy::Reject)
    }

    fn finalize_response(
        received: &[u8],
        verb: &str,
        max_header_bytes: usize,
        body_cap: usize,
    ) -> Result<Vec<u8>, DomainError> {
        let exchange = Self::parse_raw_exchange(received, verb, max_header_bytes, body_cap)?;
        if (300..400).contains(&exchange.status) {
            if let Some(location) = exchange_header(&exchange.headers, "location")
                && HeaderSanitize::validate_location(location).is_err()
            {
                return Err(Self::error(ErrorKind::Forbidden, "FACADE_LOCATION_UNSAFE", "outbound Location header rejected by sanitizer"));
            }
            return Err(Self::error(ErrorKind::Forbidden, "FACADE_REDIRECT_BLOCKED", "outbound redirect rejected by no-follow policy"));
        }
        if exchange.status != 200 {
            return Err(Self::error(ErrorKind::Unavailable, "FACADE_HTTP_STATUS", "outbound response status is not 200"));
        }
        Self::decode_body(&exchange.headers, &exchange.body, exchange.body_cap, decode_impl::HtmlPolicy::Reject)
    }

    pub(crate) fn header_value<'a>(head: &'a str, name: &str) -> Option<&'a str> {
        head.lines()
            .skip(1)
            .filter_map(|line| line.split_once(':'))
            .find(|(key, _)| key.trim().eq_ignore_ascii_case(name))
            .map(|(_, value)| value.trim())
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
        (false, OutboundScheme::Http) => format!("{authority}:80"),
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

/// Whether request mutators still have to run for this call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MutatorPolicy {
    /// Run the registered request mutators.
    Apply,
    /// A logical caller already applied them (retry attempts).
    AlreadyApplied,
}

/// One parsed pinned exchange before status policy and decoding.
pub(crate) struct RawExchange {
    pub(crate) status: u16,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
    pub(crate) body_cap: usize,
}

pub(crate) fn exchange_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(key, _)| key.eq_ignore_ascii_case(name)).map(|(_, value)| value.as_str())
}
