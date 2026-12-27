//! Ergonomic multi-protocol [`TestClient`] bound to an isolated [`TestHarness`].

use orion_contracts::DomainError;

use crate::harness::{HarnessResponse, TestHarness};
use crate::harness_request::HarnessRequest;

/// Multi-protocol in-memory test client bound to a [`TestHarness`].
#[derive(Debug, Clone)]
pub struct TestClient<'a> {
    harness: &'a TestHarness,
    bearer_token: Option<String>,
}

impl<'a> TestClient<'a> {
    /// Creates a [`TestClient`] targeting `harness`.
    pub const fn new(harness: &'a TestHarness) -> Self {
        Self {
            harness,
            bearer_token: None,
        }
    }

    /// Attaches a bearer token for authorization boundary tests.
    #[must_use]
    pub fn with_bearer(mut self, token: impl Into<String>) -> Self {
        self.bearer_token = Some(token.into());
        self
    }

    /// Returns the attached bearer token, if any.
    pub fn bearer_token(&self) -> Option<&str> {
        self.bearer_token.as_deref()
    }

    /// Starts a chainable request preset with this client's bearer token.
    #[must_use]
    pub fn request(&self, method: &str, path: &str) -> HarnessRequest<'_> {
        let request = HarnessRequest::new(self.harness, method, path);
        match &self.bearer_token {
            Some(token) => request.bearer(token.clone()),
            None => request,
        }
    }

    /// Dispatches an in-memory REST request through the bound harness.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if the harness was shut down.
    pub fn rest<F>(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        handler: F,
    ) -> Result<HarnessResponse, DomainError>
    where
        F: FnOnce(&str, &str, &[u8]) -> HarnessResponse,
    {
        self.harness.request_rest(method, path, body, handler)
    }

    /// Dispatches a raw byte payload through the bound harness.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if the harness was shut down.
    pub fn raw<F>(&self, raw: &[u8], handler: F) -> Result<Vec<u8>, DomainError>
    where
        F: FnOnce(&[u8]) -> Vec<u8>,
    {
        self.harness.request_raw(raw, handler)
    }

    /// Dispatches an in-memory WebSocket frame exchange through the bound harness.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if the harness was shut down.
    pub fn wss<F>(
        &self,
        path: &str,
        outbound_frames: &[Vec<u8>],
        handler: F,
    ) -> Result<Vec<Vec<u8>>, DomainError>
    where
        F: FnOnce(&str, &[Vec<u8>]) -> Vec<Vec<u8>>,
    {
        self.harness.request_wss(path, outbound_frames, handler)
    }

    /// Dispatches an in-memory SSE stream exchange through the bound harness.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if the harness was shut down.
    pub fn sse<F>(
        &self,
        path: &str,
        last_event_id: Option<&str>,
        handler: F,
    ) -> Result<Vec<String>, DomainError>
    where
        F: FnOnce(&str, Option<&str>) -> Vec<String>,
    {
        self.harness.request_sse(path, last_event_id, handler)
    }

    /// Dispatches an in-memory gRPC unary call through the bound harness.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if the harness was shut down.
    pub fn grpc<F>(
        &self,
        service: &str,
        method: &str,
        payload: &[u8],
        handler: F,
    ) -> Result<HarnessResponse, DomainError>
    where
        F: FnOnce(&str, &str, &[u8]) -> HarnessResponse,
    {
        self.harness.request_grpc(service, method, payload, handler)
    }
}

pub(crate) fn dispatch_wss_codec<F>(
    path: &str,
    outbound_frames: &[Vec<u8>],
    handler: F,
) -> Result<Vec<Vec<u8>>, DomainError>
where
    F: FnOnce(&str, &[Vec<u8>]) -> Vec<Vec<u8>>,
{
    #[cfg(feature = "wss")]
    {
        use orion_contracts::ErrorKind;
        use orion_transport_wss::{WssFrame, WssFrameCodec, WssOpcode, WssRole};
        let client_codec = WssFrameCodec::new(WssRole::Client, 1_048_576);
        let server_codec = WssFrameCodec::new(WssRole::Server, 1_048_576);
        let mut decoded_inbound = Vec::with_capacity(outbound_frames.len());
        for raw in outbound_frames {
            let wire = client_codec.encode(
                &WssFrame {
                    fin: true,
                    opcode: WssOpcode::Binary,
                    payload: raw.clone(),
                },
                Some([0x11, 0x22, 0x33, 0x44]),
            );
            let (frame, _) = server_codec.decode(&wire).map_err(|_e| {
                DomainError::new(
                    ErrorKind::InvalidInput,
                    "HARNESS_WSS_FRAME",
                    "invalid outbound WebSocket frame",
                )
            })?;
            decoded_inbound.push(frame.payload);
        }
        let replies = handler(path, &decoded_inbound);
        let mut decoded_replies = Vec::with_capacity(replies.len());
        for raw in replies {
            let wire = server_codec.encode(
                &WssFrame {
                    fin: true,
                    opcode: WssOpcode::Binary,
                    payload: raw,
                },
                None,
            );
            let (frame, _) = client_codec.decode(&wire).map_err(|_e| {
                DomainError::new(
                    ErrorKind::InvalidInput,
                    "HARNESS_WSS_FRAME",
                    "invalid reply WebSocket frame",
                )
            })?;
            decoded_replies.push(frame.payload);
        }
        Ok(decoded_replies)
    }
    #[cfg(not(feature = "wss"))]
    {
        Ok(handler(path, outbound_frames))
    }
}

pub(crate) fn dispatch_sse_codec<F>(
    path: &str,
    last_event_id: Option<&str>,
    handler: F,
) -> Result<Vec<String>, DomainError>
where
    F: FnOnce(&str, Option<&str>) -> Vec<String>,
{
    let events = handler(path, last_event_id);
    #[cfg(feature = "outbound-sse")]
    {
        let mut client = orion_client::SseClient::new(65_536, 100, 1_000, 3);
        let mut decoded = Vec::with_capacity(events.len());
        for ev in events {
            let preframed = ev.lines().next().is_some_and(|line| {
                line.starts_with("data:")
                    || line.starts_with("event:")
                    || line.starts_with("id:")
                    || line.starts_with("retry:")
            });
            let framed = if preframed {
                if ev.ends_with("\n\n") {
                    ev
                } else {
                    format!("{ev}\n\n")
                }
            } else {
                let mut block = String::with_capacity(ev.len() + 8 * ev.lines().count());
                for line in ev.lines() {
                    block.push_str("data: ");
                    block.push_str(line);
                    block.push('\n');
                }
                block.push('\n');
                block
            };
            let parsed = client.push_bytes(framed.as_bytes())?;
            for item in parsed {
                decoded.push(item.data);
            }
        }
        Ok(decoded)
    }
    #[cfg(not(feature = "outbound-sse"))]
    {
        Ok(events)
    }
}

pub(crate) fn dispatch_grpc_codec<F>(
    service: &str,
    method: &str,
    payload: &[u8],
    handler: F,
) -> Result<HarnessResponse, DomainError>
where
    F: FnOnce(&str, &str, &[u8]) -> HarnessResponse,
{
    #[cfg(feature = "grpc")]
    {
        use orion_contracts::ErrorKind;
        use orion_transport_grpc::{
            DEFAULT_MAX_GRPC_MESSAGE_BYTES, GrpcCompression, decode_grpc_frame, encode_grpc_frame,
        };
        let req_wire = encode_grpc_frame(
            GrpcCompression::Uncompressed,
            payload,
            DEFAULT_MAX_GRPC_MESSAGE_BYTES,
        )
        .map_err(|_e| {
            DomainError::new(
                ErrorKind::InvalidInput,
                "HARNESS_GRPC_FRAME",
                "invalid outbound gRPC frame",
            )
        })?;
        let (_, req_payload) =
            decode_grpc_frame(&req_wire, DEFAULT_MAX_GRPC_MESSAGE_BYTES).map_err(|_e| {
                DomainError::new(
                    ErrorKind::InvalidInput,
                    "HARNESS_GRPC_FRAME",
                    "corrupt gRPC request frame",
                )
            })?;
        let mut resp = handler(service, method, req_payload);
        let resp_wire = encode_grpc_frame(
            GrpcCompression::Uncompressed,
            &resp.body,
            DEFAULT_MAX_GRPC_MESSAGE_BYTES,
        )
        .map_err(|_e| {
            DomainError::new(
                ErrorKind::InvalidInput,
                "HARNESS_GRPC_FRAME",
                "invalid gRPC response frame",
            )
        })?;
        let (_, resp_payload) =
            decode_grpc_frame(&resp_wire, DEFAULT_MAX_GRPC_MESSAGE_BYTES).map_err(|_e| {
                DomainError::new(
                    ErrorKind::InvalidInput,
                    "HARNESS_GRPC_FRAME",
                    "corrupt gRPC response frame",
                )
            })?;
        resp.body = resp_payload.to_vec();
        Ok(resp)
    }
    #[cfg(not(feature = "grpc"))]
    {
        Ok(handler(service, method, payload))
    }
}
