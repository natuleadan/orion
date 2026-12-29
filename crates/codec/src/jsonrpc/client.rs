//! In-flight JSON-RPC 2.0 ID correlator and atomic `BatchBuilder` (`no_std` + `alloc`).

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::json::{JsonValue, to_json_string};

use super::encode::{notification_to_value, request_to_value};
use super::parse::parse_response_payload;
use super::{JsonRpcLimits, RpcId, RpcNotification, RpcRequest, RpcResponse};

/// Error returned by [`JsonRpcClient`] or [`BatchBuilder`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RpcClientError {
    /// Pending request table reached its configured `max_pending` cap.
    PendingLimitReached,
    /// Caller attempted to register an ID already in flight.
    DuplicatePendingId,
    /// Batch builder cannot emit an empty batch.
    EmptyBatch,
    /// Response payload failed syntax or structural validation.
    InvalidResponse,
    /// Response carried an ID not registered as pending.
    UnknownResponseId,
}

impl fmt::Display for RpcClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PendingLimitReached => f.write_str("JSON-RPC in-flight request table is full"),
            Self::DuplicatePendingId => f.write_str("JSON-RPC request id is already pending"),
            Self::EmptyBatch => f.write_str("JSON-RPC batch must contain at least one entry"),
            Self::InvalidResponse => f.write_str("malformed JSON-RPC response payload"),
            Self::UnknownResponseId => f.write_str("JSON-RPC response id has no matching in-flight entry"),
        }
    }
}

impl core::error::Error for RpcClientError {}

/// Sans-I/O JSON-RPC 2.0 request correlator tracking bounded in-flight IDs.
#[derive(Debug, Clone)]
pub struct JsonRpcClient {
    next_id: i64,
    max_pending: usize,
    pending: BTreeSet<RpcId>,
}

impl JsonRpcClient {
    /// Creates a client correlator allowing at most `max_pending` concurrent requests (`>= 1`).
    #[must_use]
    pub fn new(max_pending: usize) -> Self {
        Self {
            next_id: 1,
            max_pending: max_pending.max(1),
            pending: BTreeSet::new(),
        }
    }

    /// Returns how many requests are currently awaiting responses.
    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// Issues and encodes a new request with an auto-assigned sequential integer ID.
    ///
    /// # Errors
    ///
    /// Returns [`RpcClientError::PendingLimitReached`] if `max_pending` is reached.
    pub fn prepare_call(
        &mut self,
        method: impl Into<String>,
        params: Option<JsonValue>,
    ) -> Result<(RpcId, String), RpcClientError> {
        if self.pending.len() >= self.max_pending {
            return Err(RpcClientError::PendingLimitReached);
        }
        let id = RpcId::Int(self.next_id);
        self.next_id = self.next_id.wrapping_add(1);
        if !self.pending.insert(id.clone()) {
            return Err(RpcClientError::DuplicatePendingId);
        }
        let req = RpcRequest {
            id: id.clone(),
            method: method.into(),
            params,
        };
        let wire = super::encode::encode_request(&req).map_err(|_e| {
            let _ = self.pending.remove(&id);
            RpcClientError::InvalidResponse
        })?;
        Ok((id, wire))
    }

    /// Starts a [`BatchBuilder`] borrowing this client; committing registers all batch IDs atomically.
    #[must_use]
    pub fn batch(&mut self) -> BatchBuilder<'_> {
        BatchBuilder {
            client: self,
            staged_ids: Vec::new(),
            items: Vec::new(),
        }
    }

    /// Correlates an incoming JSON-RPC response or batch of responses against pending IDs.
    ///
    /// # Errors
    ///
    /// Returns [`RpcClientError::InvalidResponse`] on malformed JSON or
    /// [`RpcClientError::UnknownResponseId`] if any response ID is unrecognized.
    pub fn receive(
        &mut self,
        payload: &str,
        limits: JsonRpcLimits,
    ) -> Result<Vec<RpcResponse>, RpcClientError> {
        let responses =
            parse_response_payload(payload, limits).map_err(|_e| RpcClientError::InvalidResponse)?;
        // Validate every non-null response ID before mutating `self.pending` (atomic rollback).
        let mut seen = BTreeSet::new();
        for resp in &responses {
            if resp.id != RpcId::Null && (!self.pending.contains(&resp.id) || !seen.insert(resp.id.clone())) {
                return Err(RpcClientError::UnknownResponseId);
            }
        }
        for resp in &responses {
            if resp.id != RpcId::Null {
                let _ = self.pending.remove(&resp.id);
            }
        }
        Ok(responses)
    }
}

/// Transactional builder for outbound JSON-RPC 2.0 batch arrays.
#[derive(Debug)]
pub struct BatchBuilder<'a> {
    client: &'a mut JsonRpcClient,
    staged_ids: Vec<RpcId>,
    items: Vec<JsonValue>,
}

impl BatchBuilder<'_> {
    /// Appends a request with an explicit `id` to the staged batch.
    ///
    /// # Errors
    ///
    /// Returns [`RpcClientError::PendingLimitReached`] or [`RpcClientError::DuplicatePendingId`].
    pub fn push_request(
        &mut self,
        id: RpcId,
        method: impl Into<String>,
        params: Option<JsonValue>,
    ) -> Result<(), RpcClientError> {
        if self.client.pending.len() + self.staged_ids.len() >= self.client.max_pending {
            return Err(RpcClientError::PendingLimitReached);
        }
        if self.client.pending.contains(&id) || self.staged_ids.contains(&id) {
            return Err(RpcClientError::DuplicatePendingId);
        }
        let req = RpcRequest {
            id: id.clone(),
            method: method.into(),
            params,
        };
        self.staged_ids.push(id);
        self.items.push(request_to_value(&req));
        Ok(())
    }

    /// Appends a notification (no response ID expected) to the staged batch.
    pub fn push_notification(&mut self, method: impl Into<String>, params: Option<JsonValue>) {
        let notif = RpcNotification {
            method: method.into(),
            params,
        };
        self.items.push(notification_to_value(&notif));
    }

    /// Commits all staged request IDs into the client and returns the serialized JSON array.
    ///
    /// # Errors
    ///
    /// Returns [`RpcClientError::EmptyBatch`] when no entries were added.
    pub fn finish(self) -> Result<String, RpcClientError> {
        if self.items.is_empty() {
            return Err(RpcClientError::EmptyBatch);
        }
        let wire = to_json_string(&JsonValue::Array(self.items))
            .map_err(|_e| RpcClientError::InvalidResponse)?;
        for id in self.staged_ids {
            let _ = self.client.pending.insert(id);
        }
        Ok(wire)
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::String;
    use super::{JsonRpcClient, RpcClientError};
    use crate::json::JsonValue;
    use crate::jsonrpc::{
        ERR_INVALID_REQUEST, ERR_PARSE_ERROR, JsonRpcLimits, RpcId, RpcIncoming, RpcMessage,
        RpcOutcome, RpcResponse, encode_batch_responses, parse_incoming,
    };

    #[test]
    fn parser_distinguishes_omitted_id_null_id_int_vs_str_and_rejects_bad_params() {
        let lim = JsonRpcLimits::default();
        // Omitted id -> Notification.
        let notif = parse_incoming(r#"{"jsonrpc":"2.0","method":"ping"}"#, lim);
        assert!(matches!(notif, RpcIncoming::Single(RpcMessage::Notification(_))));

        // Explicit null id -> Request with RpcId::Null.
        let null_req = parse_incoming(r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#, lim);
        assert!(matches!(null_req, RpcIncoming::Single(RpcMessage::Request(r)) if r.id == RpcId::Null));

        // Int 1 vs Str "1" preserved distinctly.
        let int_req = parse_incoming(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#, lim);
        let str_req = parse_incoming(r#"{"jsonrpc":"2.0","id":"1","method":"ping"}"#, lim);
        assert!(matches!(int_req, RpcIncoming::Single(RpcMessage::Request(r)) if r.id == RpcId::Int(1)));
        assert!(matches!(str_req, RpcIncoming::Single(RpcMessage::Request(r)) if r.id == RpcId::Str(String::from("1"))));

        // Scalar params rejected (-32600), empty batch rejected (-32600), trailing bytes (-32700).
        let scalar = parse_incoming(r#"{"jsonrpc":"2.0","id":1,"method":"m","params":42}"#, lim);
        assert!(matches!(scalar, RpcIncoming::Single(RpcMessage::Invalid(e)) if e.code == ERR_INVALID_REQUEST));
        let empty_batch = parse_incoming("[]", lim);
        assert!(matches!(empty_batch, RpcIncoming::Single(RpcMessage::Invalid(e)) if e.code == ERR_INVALID_REQUEST));
        let trailing = parse_incoming(r#"{"jsonrpc":"2.0","id":1,"method":"m"} garbage"#, lim);
        assert!(matches!(trailing, RpcIncoming::Single(RpcMessage::Invalid(e)) if e.code == ERR_PARSE_ERROR));
    }

    #[test]
    fn client_correlates_out_of_order_batch_and_rolls_back_unknown_id() {
        let mut client = JsonRpcClient::new(4);
        let mut batch = client.batch();
        batch.push_request(RpcId::Int(1), "a", None).expect("req 1");
        batch.push_request(RpcId::Str(String::from("1")), "b", None).expect("req str 1");
        batch.push_notification("notify", None);
        let _wire = batch.finish().expect("batch wire");
        assert_eq!(client.pending_count(), 2);

        // Unknown ID must roll back and leave pending untouched.
        let bad = encode_batch_responses(&[
            RpcResponse::ok(RpcId::Int(1), JsonValue::Bool(true)),
            RpcResponse::ok(RpcId::Int(999), JsonValue::Bool(false)),
        ])
        .expect("encode bad");
        assert_eq!(client.receive(&bad, JsonRpcLimits::default()), Err(RpcClientError::UnknownResponseId));
        assert_eq!(client.pending_count(), 2);

        // Out-of-order valid batch clears both pending IDs.
        let good = encode_batch_responses(&[
            RpcResponse::ok(RpcId::Str(String::from("1")), JsonValue::Integer(2)),
            RpcResponse::ok(RpcId::Int(1), JsonValue::Integer(1)),
        ])
        .expect("encode good");
        let res = client.receive(&good, JsonRpcLimits::default()).expect("correlated");
        assert_eq!(res.len(), 2);
        assert_eq!(res[0].outcome, RpcOutcome::Result(JsonValue::Integer(2)));
        assert_eq!(client.pending_count(), 0);
    }
}
