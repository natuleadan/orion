//! RFC 6455 HTTP/1.1 `101` and RFC 8441 HTTP/2 `200` WebSocket handshakes with fail-closed `Origin`.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use orion_crypto::decode_base64;

use crate::codec::{WssError, compute_accept_key};

/// Fail-closed WebSocket handshake policy (`Origin` allowlist and optional subprotocols).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HandshakePolicy {
 /// Allowed `Origin` header values (empty list rejects all cross-origin browser handshakes).
    pub allowed_origins: Vec<String>,
 /// Supported `Sec-WebSocket-Protocol` tokens in server preference order.
    pub supported_subprotocols: Vec<String>,
}

impl HandshakePolicy {
 /// Creates a [`HandshakePolicy`] with explicit allowed `Origin` values.
    pub fn new(allowed_origins: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            allowed_origins: allowed_origins.into_iter().map(Into::into).collect(),
            supported_subprotocols: Vec::new(),
        }
    }

 /// Validates an `Origin` header in fail-closed mode.
 ///
 /// # Errors
 ///
 /// Returns [`WssError::ProtocolError`] if `Origin` is missing or not allowlisted.
    pub fn validate_origin(&self, origin: Option<&str>) -> Result<(), WssError> {
        let Some(orig) = origin.map(str::trim).filter(|s| !s.is_empty()) else {
            return Err(WssError::ProtocolError);
        };
        if self
            .allowed_origins
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(orig))
        {
            Ok(())
        } else {
            Err(WssError::ProtocolError)
        }
    }

    fn negotiate_subprotocol(&self, offered: Option<&str>) -> Option<String> {
        let offered = offered?;
        for proto in &self.supported_subprotocols {
            if offered
                .split(',')
                .map(str::trim)
                .any(|tok| tok.eq_ignore_ascii_case(proto))
            {
                return Some(proto.clone());
            }
        }
        None
    }
}

/// Validated RFC 6455 HTTP/1.1 `101 Switching Protocols` response metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct H1UpgradeResponse {
 /// Computed `Sec-WebSocket-Accept` header value.
    pub accept_key: String,
 /// Negotiated `Sec-WebSocket-Protocol`, if any.
    pub subprotocol: Option<String>,
}

impl H1UpgradeResponse {
 /// Renders the HTTP/1.1 `101 Switching Protocols` wire response.
    pub fn to_http_bytes(&self) -> Vec<u8> {
        let mut out = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n",
            self.accept_key
        );
        if let Some(ref proto) = self.subprotocol {
            let _ = write!(out, "Sec-WebSocket-Protocol: {proto}\r\n");
        }
        out.push_str("\r\n");
        out.into_bytes()
    }
}

/// Validated RFC 8441 HTTP/2 Extended CONNECT `200 OK` response metadata (no `Sec-WebSocket-Accept`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct H2ConnectResponse {
 /// HTTP/2 status (`200`).
    pub status: u16,
 /// Negotiated `Sec-WebSocket-Protocol`, if any.
    pub subprotocol: Option<String>,
}

impl H2ConnectResponse {
    /// Renders the surrogate HTTP wire form of the RFC 8441 `200 OK` response.
    pub fn to_http_bytes(&self) -> Vec<u8> {
        let mut out = format!("HTTP/1.1 {} OK\r\n", self.status);
        if let Some(ref proto) = self.subprotocol {
            let _ = write!(out, "Sec-WebSocket-Protocol: {proto}\r\n");
        }
        out.push_str("connection: Upgrade\r\n\r\n");
        out.into_bytes()
    }
}

/// Parses and validates an RFC 6455 HTTP/1.1 WebSocket upgrade request.
///
/// # Errors
///
/// Returns [`WssError::ProtocolError`] if method, `Connection: upgrade`, `Upgrade: websocket`,
/// `Sec-WebSocket-Version: 13`, 16-byte `Sec-WebSocket-Key`, or `Origin` fails validation.
pub fn parse_h1_upgrade_request(
    raw_request: &str,
    policy: &HandshakePolicy,
) -> Result<H1UpgradeResponse, WssError> {
    let mut lines = raw_request.split("\r\n");
    let request_line = lines.next().ok_or(WssError::ProtocolError)?;
    if !request_line.starts_with("GET ") {
        return Err(WssError::ProtocolError);
    }

    let mut has_upgrade_conn = false;
    let mut has_ws_upgrade = false;
    let mut has_v13 = false;
    let mut key: Option<&str> = None;
    let mut origin: Option<&str> = None;
    let mut offered_proto: Option<&str> = None;

    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((name, val)) = line.split_once(':') else {
            return Err(WssError::ProtocolError);
        };
        let lower_name = name.trim().to_ascii_lowercase();
        let val = val.trim();
        match lower_name.as_str() {
            "connection" => {
                if val
                    .split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
                {
                    has_upgrade_conn = true;
                }
            }
            "upgrade" => {
                if val.eq_ignore_ascii_case("websocket") {
                    has_ws_upgrade = true;
                }
            }
            "sec-websocket-version" => {
                if val == "13" {
                    has_v13 = true;
                }
            }
            "sec-websocket-key" => {
                if key.is_some() {
                    return Err(WssError::ProtocolError);
                }
                key = Some(val);
            }
            "origin" => origin = Some(val),
            "sec-websocket-protocol" => offered_proto = Some(val),
            _ => {}
        }
    }

    if !(has_upgrade_conn && has_ws_upgrade && has_v13) {
        return Err(WssError::ProtocolError);
    }
    policy.validate_origin(origin)?;
    let key_str = key.ok_or(WssError::ProtocolError)?;
    if key_str.len() != 24 {
        return Err(WssError::ProtocolError);
    }
    let decoded_key = decode_base64(key_str).map_err(|_e| WssError::ProtocolError)?;
    if decoded_key.len() != 16 {
        return Err(WssError::ProtocolError);
    }

    Ok(H1UpgradeResponse {
        accept_key: compute_accept_key(key_str),
        subprotocol: policy.negotiate_subprotocol(offered_proto),
    })
}

/// Validates an RFC 8441 HTTP/2 Extended `CONNECT` (`:protocol = websocket`) handshake.
///
/// # Errors
///
/// Returns [`WssError::ProtocolError`] if method != `CONNECT`, `:protocol` != `websocket`,
/// or `Origin` fails [`HandshakePolicy::validate_origin`].
pub fn parse_h2_connect_request(
    method: &str,
    protocol: &str,
    origin: Option<&str>,
    offered_subprotocol: Option<&str>,
    policy: &HandshakePolicy,
) -> Result<H2ConnectResponse, WssError> {
    if !method.eq_ignore_ascii_case("CONNECT") || !protocol.eq_ignore_ascii_case("websocket") {
        return Err(WssError::ProtocolError);
    }
    policy.validate_origin(origin)?;
    Ok(H2ConnectResponse {
        status: 200,
        subprotocol: policy.negotiate_subprotocol(offered_subprotocol),
    })
}

#[cfg(test)]
mod handshake_hardening_tests {
    use super::{HandshakePolicy, parse_h1_upgrade_request};
    use crate::codec::WssError;

    #[test]
    fn rejects_duplicate_and_non_canonical_websocket_key() {
        let policy = HandshakePolicy::default();
        let dup = "GET /ws HTTP/1.1\r\n\
            Host: example.com\r\n\
            Upgrade: websocket\r\n\
            Connection: Upgrade\r\n\
            Sec-WebSocket-Version: 13\r\n\
            Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
            Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
        assert_eq!(
            parse_h1_upgrade_request(dup, &policy),
            Err(WssError::ProtocolError)
        );

        let short_key = "GET /ws HTTP/1.1\r\n\
            Host: example.com\r\n\
            Upgrade: websocket\r\n\
            Connection: Upgrade\r\n\
            Sec-WebSocket-Version: 13\r\n\
            Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ\r\n\r\n";
        assert_eq!(
            parse_h1_upgrade_request(short_key, &policy),
            Err(WssError::ProtocolError)
        );
    }
}
