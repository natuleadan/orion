//! Deterministic JSON-RPC 2.0 encoders (`no_std` + `alloc`).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use crate::error::CodecError;
use crate::json::{JsonValue, to_json_string};

use super::{JSONRPC_VERSION, RpcError, RpcId, RpcNotification, RpcOutcome, RpcRequest, RpcResponse};

/// Encodes a single JSON-RPC 2.0 request to compact JSON text.
///
/// # Errors
///
/// Returns [`CodecError`] if the payload exceeds serializer bounds.
pub fn encode_request(req: &RpcRequest) -> Result<String, CodecError> {
    to_json_string(&request_to_value(req))
}

/// Encodes a single JSON-RPC 2.0 notification (`id` omitted) to compact JSON text.
///
/// # Errors
///
/// Returns [`CodecError`] if the payload exceeds serializer bounds.
pub fn encode_notification(notif: &RpcNotification) -> Result<String, CodecError> {
    to_json_string(&notification_to_value(notif))
}

/// Encodes a single JSON-RPC 2.0 response to compact JSON text.
///
/// # Errors
///
/// Returns [`CodecError`] if the payload exceeds serializer bounds.
pub fn encode_response(resp: &RpcResponse) -> Result<String, CodecError> {
    to_json_string(&response_to_value(resp))
}

/// Encodes a non-empty batch of responses to compact JSON array text.
///
/// # Errors
///
/// Returns [`CodecError`] if the payload exceeds serializer bounds.
pub fn encode_batch_responses(responses: &[RpcResponse]) -> Result<String, CodecError> {
    let items: Vec<JsonValue> = responses.iter().map(response_to_value).collect();
    to_json_string(&JsonValue::Array(items))
}

pub(crate) fn request_to_value(req: &RpcRequest) -> JsonValue {
    let mut fields = BTreeMap::new();
    fields.insert(String::from("jsonrpc"), JsonValue::String(String::from(JSONRPC_VERSION)));
    fields.insert(String::from("id"), id_to_value(&req.id));
    fields.insert(String::from("method"), JsonValue::String(req.method.clone()));
    if let Some(ref params) = req.params {
        fields.insert(String::from("params"), params.clone());
    }
    JsonValue::Object(fields)
}

pub(crate) fn notification_to_value(notif: &RpcNotification) -> JsonValue {
    let mut fields = BTreeMap::new();
    fields.insert(String::from("jsonrpc"), JsonValue::String(String::from(JSONRPC_VERSION)));
    fields.insert(String::from("method"), JsonValue::String(notif.method.clone()));
    if let Some(ref params) = notif.params {
        fields.insert(String::from("params"), params.clone());
    }
    JsonValue::Object(fields)
}

fn response_to_value(resp: &RpcResponse) -> JsonValue {
    let mut fields = BTreeMap::new();
    fields.insert(String::from("jsonrpc"), JsonValue::String(String::from(JSONRPC_VERSION)));
    fields.insert(String::from("id"), id_to_value(&resp.id));
    match &resp.outcome {
        RpcOutcome::Result(res) => {
            fields.insert(String::from("result"), res.clone());
        }
        RpcOutcome::Error(err) => {
            fields.insert(String::from("error"), error_to_value(err));
        }
    }
    JsonValue::Object(fields)
}

fn error_to_value(err: &RpcError) -> JsonValue {
    let mut fields = BTreeMap::new();
    fields.insert(String::from("code"), JsonValue::Integer(i64::from(err.code)));
    fields.insert(String::from("message"), JsonValue::String(err.message.clone()));
    if let Some(ref data) = err.data {
        fields.insert(String::from("data"), data.clone());
    }
    JsonValue::Object(fields)
}

fn id_to_value(id: &RpcId) -> JsonValue {
    match id {
        RpcId::Int(n) => JsonValue::Integer(*n),
        RpcId::Str(s) => JsonValue::String(s.clone()),
        RpcId::Null => JsonValue::Null,
    }
}
