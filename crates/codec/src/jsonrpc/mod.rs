//! JSON-RPC 2.0 wire parser/encoder and request-ID tracker (`no_std` + `alloc`).

pub mod client;
pub mod encode;
pub mod parse;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::json::JsonValue;

pub use client::{BatchBuilder, JsonRpcClient, RpcClientError};
pub use encode::{encode_batch_responses, encode_notification, encode_request, encode_response};
pub use parse::{parse_incoming, parse_response_payload};

/// Required `"jsonrpc"` protocol version tag.
pub const JSONRPC_VERSION: &str = "2.0";
/// JSON-RPC 2.0 parse error code (`-32700`).
pub const ERR_PARSE_ERROR: i32 = -32_700;
/// JSON-RPC 2.0 invalid request code (`-32600`).
pub const ERR_INVALID_REQUEST: i32 = -32_600;
/// JSON-RPC 2.0 method not found code (`-32601`).
pub const ERR_METHOD_NOT_FOUND: i32 = -32_601;
/// JSON-RPC 2.0 invalid params code (`-32602`).
pub const ERR_INVALID_PARAMS: i32 = -32_602;
/// JSON-RPC 2.0 internal error code (`-32603`).
pub const ERR_INTERNAL_ERROR: i32 = -32_603;

/// Bounds enforced when parsing incoming JSON-RPC 2.0 payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JsonRpcLimits {
    /// Maximum raw input payload in bytes.
    pub max_bytes: usize,
    /// Maximum number of entries in a JSON-RPC batch array.
    pub max_batch_len: usize,
    /// Maximum JSON nesting depth.
    pub max_depth: usize,
}

impl Default for JsonRpcLimits {
    fn default() -> Self {
        Self {
            max_bytes: 1_048_576,
            max_batch_len: 64,
            max_depth: 32,
        }
    }
}

/// Strictly typed JSON-RPC 2.0 identifier preserving `1` vs `"1"` vs `null`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum RpcId {
    /// Exact 64-bit signed integer identifier (floats rejected).
    Int(i64),
    /// String identifier.
    Str(String),
    /// Explicit JSON `null` identifier.
    Null,
}

/// Structured JSON-RPC 2.0 error object.
#[derive(Debug, Clone, PartialEq)]
pub struct RpcError {
    /// Standard or server-defined error code.
    pub code: i32,
    /// Short human-readable diagnostic message.
    pub message: String,
    /// Optional structured error detail payload.
    pub data: Option<JsonValue>,
}

impl RpcError {
    /// Constructs an [`RpcError`] with no attached `data`.
    #[must_use]
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }

    /// Attaches optional structured error data.
    #[must_use]
    pub fn with_data(mut self, data: JsonValue) -> Self {
        self.data = Some(data);
        self
    }

    /// Converts a [`orion_contracts::DomainError`] into a sanitized JSON-RPC 2.0 error
    /// tagged with `{"class": "domain" | "internal", "code": ...}` in `data`.
    #[must_use]
    pub fn from_domain_sanitized(err: &orion_contracts::DomainError) -> Self {
        let (class, wire_code, wire_msg) = err.rpc_sanitized();
        let rpc_code = match err.kind() {
            orion_contracts::ErrorKind::InvalidInput | orion_contracts::ErrorKind::BadRequest => {
                ERR_INVALID_PARAMS
            }
            orion_contracts::ErrorKind::NotFound => ERR_METHOD_NOT_FOUND,
            orion_contracts::ErrorKind::Internal
            | orion_contracts::ErrorKind::Unavailable
            | orion_contracts::ErrorKind::Timeout
            | orion_contracts::ErrorKind::Cancelled => ERR_INTERNAL_ERROR,
            _ => -32000,
        };
        let class_label = match class {
            orion_contracts::RpcErrorClass::Domain => "domain",
            orion_contracts::RpcErrorClass::Internal | _ => "internal",
        };
        let mut data = alloc::collections::BTreeMap::new();
        data.insert(String::from("class"), JsonValue::String(String::from(class_label)));
        data.insert(String::from("code"), JsonValue::String(String::from(wire_code)));
        Self {
            code: rpc_code,
            message: String::from(wire_msg),
            data: Some(JsonValue::Object(data)),
        }
    }
}

impl fmt::Display for RpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "JSON-RPC error {}: {}", self.code, self.message)
    }
}

impl core::error::Error for RpcError {}

/// JSON-RPC 2.0 request expecting a response (carries an explicit `id`).
#[derive(Debug, Clone, PartialEq)]
pub struct RpcRequest {
    /// Correlation identifier (`Int`, `Str`, or explicit `Null`).
    pub id: RpcId,
    /// Method name.
    pub method: String,
    /// Optional structured parameters (guaranteed `Object` or `Array` when parsed).
    pub params: Option<JsonValue>,
}

/// JSON-RPC 2.0 notification (`id` member omitted; produces no response).
#[derive(Debug, Clone, PartialEq)]
pub struct RpcNotification {
    /// Method name.
    pub method: String,
    /// Optional structured parameters (guaranteed `Object` or `Array` when parsed).
    pub params: Option<JsonValue>,
}

/// Mutually exclusive response payload (`result` xor `error`).
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum RpcOutcome {
    /// Successful result payload.
    Result(JsonValue),
    /// Error payload.
    Error(RpcError),
}

/// JSON-RPC 2.0 response envelope.
#[derive(Debug, Clone, PartialEq)]
pub struct RpcResponse {
    /// Echoed identifier (`RpcId::Null` for parse/invalid-request failures).
    pub id: RpcId,
    /// Carries either a success payload or an error object.
    pub outcome: RpcOutcome,
}

impl RpcResponse {
    /// Builds a success response.
    #[must_use]
    pub const fn ok(id: RpcId, result: JsonValue) -> Self {
        Self {
            id,
            outcome: RpcOutcome::Result(result),
        }
    }

    /// Builds an error response.
    #[must_use]
    pub const fn err(id: RpcId, error: RpcError) -> Self {
        Self {
            id,
            outcome: RpcOutcome::Error(error),
        }
    }
}

/// One decoded item inside an incoming JSON-RPC request or batch.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum RpcMessage {
    /// Valid request expecting a response.
    Request(RpcRequest),
    /// Valid notification (omitted `id`).
    Notification(RpcNotification),
    /// Malformed item inside a batch or single envelope (maps to an error response).
    Invalid(RpcError),
}

/// Top-level incoming JSON-RPC 2.0 payload.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum RpcIncoming {
    /// Single request, notification, or invalid envelope.
    Single(RpcMessage),
    /// Non-empty batch of entries.
    Batch(Vec<RpcMessage>),
}

#[cfg(test)]
mod tests {
    use super::{ERR_INTERNAL_ERROR, ERR_INVALID_PARAMS, RpcError};
    use crate::json::JsonValue;
    use orion_contracts::{DomainError, ErrorKind};

    #[test]
    fn from_domain_sanitized_tags_domain_and_scrubs_internal_errors() {
        let internal = DomainError::new(ErrorKind::Internal, "DB_CRASH", "sql secret leaked");
        let rpc_int = RpcError::from_domain_sanitized(&internal);
        assert_eq!(rpc_int.code, ERR_INTERNAL_ERROR);
        assert_eq!(rpc_int.message, "internal error");
        let Some(JsonValue::Object(ref data)) = rpc_int.data else {
            panic!("expected structured data");
        };
        assert_eq!(data.get("class"), Some(&JsonValue::String(alloc::string::String::from("internal"))));

        let domain = DomainError::new(ErrorKind::InvalidInput, "BAD_QTY", "qty must be > 0");
        let rpc_dom = RpcError::from_domain_sanitized(&domain);
        assert_eq!(rpc_dom.code, ERR_INVALID_PARAMS);
        assert_eq!(rpc_dom.message, "qty must be > 0");
        let Some(JsonValue::Object(ref d2)) = rpc_dom.data else {
            panic!("expected structured data");
        };
        assert_eq!(d2.get("class"), Some(&JsonValue::String(alloc::string::String::from("domain"))));
        assert_eq!(d2.get("code"), Some(&JsonValue::String(alloc::string::String::from("BAD_QTY"))));
    }
}
