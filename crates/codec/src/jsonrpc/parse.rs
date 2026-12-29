//! Strict JSON-RPC 2.0 request and response parser (`no_std` + `alloc`).

use alloc::string::String;
use alloc::vec::Vec;

use crate::json::{JsonLimits, JsonValue, parse_json_with_limits};

use super::{
    ERR_INVALID_REQUEST, ERR_PARSE_ERROR, JSONRPC_VERSION, JsonRpcLimits, RpcError, RpcId,
    RpcIncoming, RpcMessage, RpcNotification, RpcOutcome, RpcRequest, RpcResponse,
};

/// Parses an incoming JSON-RPC 2.0 request or batch payload.
///
/// Syntax errors and trailing non-whitespace bytes yield `RpcIncoming::Single(RpcMessage::Invalid(-32700))`.
/// Empty batches and invalid request envelopes yield `-32600`.
#[must_use]
pub fn parse_incoming(input: &str, limits: JsonRpcLimits) -> RpcIncoming {
    if input.len() > limits.max_bytes {
        return RpcIncoming::Single(RpcMessage::Invalid(RpcError::new(
            ERR_INVALID_REQUEST,
            "payload exceeds maximum byte limit",
        )));
    }
    let json_limits = JsonLimits {
        max_bytes: limits.max_bytes,
        max_depth: limits.max_depth,
        ..JsonLimits::default()
    };
    let Ok(value) = parse_json_with_limits(input, json_limits) else {
        return RpcIncoming::Single(RpcMessage::Invalid(RpcError::new(
            ERR_PARSE_ERROR,
            "malformed JSON payload",
        )));
    };
    match value {
        JsonValue::Object(entries) => RpcIncoming::Single(parse_request_object(entries)),
        JsonValue::Array(items) => {
            if items.is_empty() {
                return RpcIncoming::Single(RpcMessage::Invalid(RpcError::new(
                    ERR_INVALID_REQUEST,
                    "empty batch is invalid",
                )));
            }
            if items.len() > limits.max_batch_len {
                return RpcIncoming::Single(RpcMessage::Invalid(RpcError::new(
                    ERR_INVALID_REQUEST,
                    "JSON-RPC batch item count exceeds configured cap",
                )));
            }
            let mut parsed = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    JsonValue::Object(entries) => parsed.push(parse_request_object(entries)),
                    _ => parsed.push(RpcMessage::Invalid(RpcError::new(
                        ERR_INVALID_REQUEST,
                        "batch entry must be an object",
                    ))),
                }
            }
            RpcIncoming::Batch(parsed)
        }
        _ => RpcIncoming::Single(RpcMessage::Invalid(RpcError::new(
            ERR_INVALID_REQUEST,
            "JSON-RPC payload must be an object or array",
        ))),
    }
}

/// Parses an incoming JSON-RPC 2.0 response or batch of responses.
///
/// # Errors
///
/// Returns [`RpcError`] (`-32700` on syntax failure, `-32600` on structural violation).
pub fn parse_response_payload(input: &str, limits: JsonRpcLimits) -> Result<Vec<RpcResponse>, RpcError> {
    if input.len() > limits.max_bytes {
        return Err(RpcError::new(ERR_INVALID_REQUEST, "response exceeds byte limit"));
    }
    let json_limits = JsonLimits {
        max_bytes: limits.max_bytes,
        max_depth: limits.max_depth,
        ..JsonLimits::default()
    };
    let value = parse_json_with_limits(input, json_limits)
        .map_err(|_e| RpcError::new(ERR_PARSE_ERROR, "malformed JSON response"))?;
    match value {
        JsonValue::Object(entries) => Ok(alloc::vec![parse_response_object(entries)?]),
        JsonValue::Array(items) => {
            if items.is_empty() || items.len() > limits.max_batch_len {
                return Err(RpcError::new(ERR_INVALID_REQUEST, "invalid response batch length"));
            }
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    JsonValue::Object(entries) => out.push(parse_response_object(entries)?),
                    _ => return Err(RpcError::new(ERR_INVALID_REQUEST, "batch response entry must be object")),
                }
            }
            Ok(out)
        }
        _ => Err(RpcError::new(ERR_INVALID_REQUEST, "response must be object or array")),
    }
}

fn parse_request_object(entries: alloc::collections::BTreeMap<String, JsonValue>) -> RpcMessage {
    let mut version: Option<String> = None;
    let mut method: Option<String> = None;
    let mut params: Option<JsonValue> = None;
    let mut id_field: Option<Option<RpcId>> = None;

    for (key, val) in entries {
        match key.as_str() {
            "jsonrpc" => {
                if version.is_some() {
                    return invalid_req("duplicate jsonrpc member");
                }
                let JsonValue::String(s) = val else {
                    return invalid_req("jsonrpc member must be a string");
                };
                version = Some(s);
            }
            "method" => {
                if method.is_some() {
                    return invalid_req("duplicate method member");
                }
                let JsonValue::String(s) = val else {
                    return invalid_req("method member must be a string");
                };
                method = Some(s);
            }
            "params" => {
                if params.is_some() {
                    return invalid_req("duplicate params member");
                }
                match val {
                    JsonValue::Object(_) | JsonValue::Array(_) => params = Some(val),
                    _ => return invalid_req("params must be an object or array"),
                }
            }
            "id" => {
                if id_field.is_some() {
                    return invalid_req("duplicate id member");
                }
                let Ok(parsed_id) = parse_id(val) else {
                    return invalid_req("id must be integer, string, or null");
                };
                id_field = Some(Some(parsed_id));
            }
            _ => return invalid_req("unknown JSON-RPC request member"),
        }
    }

    if version.as_deref() != Some(JSONRPC_VERSION) {
        return invalid_req("jsonrpc version must be 2.0");
    }
    let Some(method_name) = method else {
        return invalid_req("missing method member");
    };
    if method_name.is_empty() {
        return invalid_req("method name must not be empty");
    }

    match id_field {
        Some(Some(id)) => RpcMessage::Request(RpcRequest {
            id,
            method: method_name,
            params,
        }),
        _ => RpcMessage::Notification(RpcNotification {
            method: method_name,
            params,
        }),
    }
}

fn parse_response_object(entries: alloc::collections::BTreeMap<String, JsonValue>) -> Result<RpcResponse, RpcError> {
    let mut version: Option<String> = None;
    let mut id: Option<RpcId> = None;
    let mut result: Option<JsonValue> = None;
    let mut error: Option<RpcError> = None;

    for (key, val) in entries {
        match key.as_str() {
            "jsonrpc" => {
                if version.is_some() {
                    return Err(RpcError::new(ERR_INVALID_REQUEST, "duplicate jsonrpc member"));
                }
                let JsonValue::String(s) = val else {
                    return Err(RpcError::new(ERR_INVALID_REQUEST, "jsonrpc must be string"));
                };
                version = Some(s);
            }
            "id" => {
                if id.is_some() {
                    return Err(RpcError::new(ERR_INVALID_REQUEST, "duplicate id member"));
                }
                id = Some(parse_id(val)?);
            }
            "result" => {
                if result.is_some() {
                    return Err(RpcError::new(ERR_INVALID_REQUEST, "duplicate result member"));
                }
                result = Some(val);
            }
            "error" => {
                if error.is_some() {
                    return Err(RpcError::new(ERR_INVALID_REQUEST, "duplicate error member"));
                }
                error = Some(parse_error_object(val)?);
            }
            _ => return Err(RpcError::new(ERR_INVALID_REQUEST, "unknown response member")),
        }
    }

    if version.as_deref() != Some(JSONRPC_VERSION) {
        return Err(RpcError::new(ERR_INVALID_REQUEST, "jsonrpc must be 2.0"));
    }
    let id = id.ok_or_else(|| RpcError::new(ERR_INVALID_REQUEST, "response missing id"))?;
    match (result, error) {
        (Some(res), None) => Ok(RpcResponse {
            id,
            outcome: RpcOutcome::Result(res),
        }),
        (None, Some(err)) => Ok(RpcResponse {
            id,
            outcome: RpcOutcome::Error(err),
        }),
        _ => Err(RpcError::new(
            ERR_INVALID_REQUEST,
            "response must contain exactly one of result or error",
        )),
    }
}

fn parse_error_object(val: JsonValue) -> Result<RpcError, RpcError> {
    let JsonValue::Object(entries) = val else {
        return Err(RpcError::new(ERR_INVALID_REQUEST, "error member must be object"));
    };
    let mut code: Option<i32> = None;
    let mut message: Option<String> = None;
    let mut data: Option<JsonValue> = None;
    for (k, v) in entries {
        match k.as_str() {
            "code" => {
                let JsonValue::Integer(n) = v else {
                    return Err(RpcError::new(ERR_INVALID_REQUEST, "error code must be integer"));
                };
                code = Some(i32::try_from(n).map_err(|_e| RpcError::new(ERR_INVALID_REQUEST, "code out of i32 range"))?);
            }
            "message" => {
                let JsonValue::String(s) = v else {
                    return Err(RpcError::new(ERR_INVALID_REQUEST, "error message must be string"));
                };
                message = Some(s);
            }
            "data" => data = Some(v),
            _ => return Err(RpcError::new(ERR_INVALID_REQUEST, "unknown error member")),
        }
    }
    Ok(RpcError {
        code: code.ok_or_else(|| RpcError::new(ERR_INVALID_REQUEST, "missing error code"))?,
        message: message.ok_or_else(|| RpcError::new(ERR_INVALID_REQUEST, "missing error message"))?,
        data,
    })
}

fn parse_id(val: JsonValue) -> Result<RpcId, RpcError> {
    match val {
        JsonValue::Integer(n) => Ok(RpcId::Int(n)),
        JsonValue::String(s) => Ok(RpcId::Str(s)),
        JsonValue::Null => Ok(RpcId::Null),
        _ => Err(RpcError::new(ERR_INVALID_REQUEST, "id must be integer, string, or null")),
    }
}

fn invalid_req(msg: &'static str) -> RpcMessage {
    RpcMessage::Invalid(RpcError::new(ERR_INVALID_REQUEST, msg))
}
