//! Live WebSocket socket loop bridging RFC 6455 connections to `WssGateway`.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use orion_contracts::{CancellationToken, DomainError};
use orion_transport_wss::{WssError, WssFrame, WssFrameCodec, WssOpcode, WssRole};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::http_server::{HttpRequest, wait_cancelled};
use crate::wss_gateway::WssGateway;

pub(crate) const DEFAULT_MAX_WSS_FRAME_BYTES: usize = 64 * 1024;

/// Outbound messages pushed from `WssGateway` to an active socket session.
#[derive(Debug, Clone)]
pub(crate) enum WssOutbound {
    /// Pre-encoded server-to-client WebSocket frame bytes.
    RawFrame(Vec<u8>),
    /// Pre-encoded RFC 6455 close frame requiring immediate write and socket close.
    Close(Vec<u8>),
}

/// Delivers a room broadcast payload to live socket senders as unmasked WS frames.
pub(crate) fn deliver_live_broadcast(
    live: &std::sync::Mutex<std::collections::BTreeMap<String, tokio::sync::mpsc::Sender<WssOutbound>>>,
    targets: Vec<String>,
    payload: &[u8],
    max_frame_bytes: usize,
) {
    if targets.is_empty() {
        return;
    }
    let opcode = if std::str::from_utf8(payload).is_ok() { WssOpcode::Text } else { WssOpcode::Binary };
    let encoded = WssFrameCodec::new(WssRole::Server, max_frame_bytes).encode(
        &WssFrame { fin: true, opcode, payload: payload.to_vec() },
        None,
    );
    if let Ok(mut map) = live.lock() {
        for cid in targets {
            if let Some(tx) = map.get(&cid)
                && tx.try_send(WssOutbound::RawFrame(encoded.clone())).is_err()
            {
                map.remove(&cid);
            }
        }
    }
}

/// Forwards pre-encoded hub control frames (`Ping`/`Close`) to live socket senders.
pub(crate) fn forward_live_frames(
    live: &std::sync::Mutex<std::collections::BTreeMap<String, tokio::sync::mpsc::Sender<WssOutbound>>>,
    frames: &[(String, Vec<u8>)],
) {
    if let Ok(mut map) = live.lock() {
        for (cid, raw) in frames {
            let is_close = raw.first().is_some_and(|b| (b & 0x0f) == 0x8);
            if is_close {
                if let Some(tx) = map.remove(cid) {
                    let _ = tx.try_send(WssOutbound::Close(raw.clone()));
                }
            } else if let Some(tx) = map.get(cid) {
                let _ = tx.try_send(WssOutbound::RawFrame(raw.clone()));
            }
        }
    }
}

/// Callback invoked for decoded inbound WebSocket text/binary frames.
pub type WssMessageHandler =
    Arc<dyn Fn(&str, WssOpcode, &[u8]) -> Option<WssFrame> + Send + Sync>;

struct LiveSessionGuard {
    gateway: Arc<WssGateway>,
    client_id: String,
}

impl Drop for LiveSessionGuard {
    fn drop(&mut self) {
        self.gateway.unregister_live(&self.client_id);
    }
}

pub(crate) fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
}

/// Upgrade authentication mode derived from gateway policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UpgradeAuth {
    /// Credentials are required whenever an auth router is configured.
    Required,
    /// Anonymous upgrades are explicitly allowed by gateway policy.
    AnonymousAllowed,
}

#[cfg(feature = "auth")]
pub(crate) fn resolve_upgrade_subject(
    request: &HttpRequest,
    auth: Option<&orion_auth::AuthRouter>,
    mode: UpgradeAuth,
) -> Result<String, DomainError> {
    let Some(router) = auth else {
        return Ok(String::new());
    };
    let bearer = request
        .headers
        .get("authorization")
        .and_then(|v| crate::pipeline_auth::bearer_scheme_token(v));
    let api_key = request.headers.get("x-api-key").map(String::as_str);
    let internal = request.headers.get("x-internal-token").map(String::as_str);
    if bearer.is_none() && api_key.is_none() && internal.is_none() {
        if mode == UpgradeAuth::AnonymousAllowed {
            return Ok(String::new());
        }
        return Err(DomainError::new(orion_contracts::ErrorKind::Unauthorized, "WSS_AUTH_REQUIRED", "websocket authentication required"));
    }
    let principal = router
        .authenticate(bearer, None, api_key, internal, None, 0)
        .map_err(DomainError::from)?;
    Ok(principal.subject_id)
}

#[cfg(not(feature = "auth"))]
pub(crate) fn resolve_upgrade_subject(
    _request: &HttpRequest,
    _mode: UpgradeAuth,
) -> Result<String, DomainError> {
    Ok(String::new())
}

fn close_frame_bytes(codec: &WssFrameCodec, code: u16, reason: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(2 + reason.len());
    payload.extend_from_slice(&code.to_be_bytes());
    payload.extend_from_slice(reason);
    codec.encode(
        &WssFrame {
            fin: true,
            opcode: WssOpcode::Close,
            payload,
        },
        None,
    )
}

enum SessionAction {
    Continue,
    Terminate,
}

async fn process_decoded_buffer<S: tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    codec: &WssFrameCodec,
    buf: &mut Vec<u8>,
    gateway: &WssGateway,
    client_id: &str,
    on_message: Option<&WssMessageHandler>,
) -> SessionAction {
    loop {
        match codec.decode(buf) {
            Ok((frame, consumed)) => {
                buf.drain(..consumed);
                let payload_len = u64::try_from(frame.payload.len()).unwrap_or(u64::MAX);
                if gateway
                    .admit_client_frame(client_id, payload_len, unix_now_ms())
                    .is_err()
                {
                    let bytes = close_frame_bytes(codec, 1008, b"quota exceeded");
                    let _ = stream.write_all(&bytes).await;
                    let _ = stream.flush().await;
                    return SessionAction::Terminate;
                }
                match frame.opcode {
                    WssOpcode::Ping => {
                        let pong = codec.encode(
                            &WssFrame {
                                fin: true,
                                opcode: WssOpcode::Pong,
                                payload: frame.payload,
                            },
                            None,
                        );
                        if stream.write_all(&pong).await.is_err() || stream.flush().await.is_err() {
                            return SessionAction::Terminate;
                        }
                    }
                    WssOpcode::Pong => {
                        gateway.observe_pong(client_id, unix_now_ms());
                    }
                    WssOpcode::Close => {
                        let ack = close_frame_bytes(codec, 1000, b"");
                        let _ = stream.write_all(&ack).await;
                        let _ = stream.flush().await;
                        let _ = stream.shutdown().await;
                        return SessionAction::Terminate;
                    }
                    WssOpcode::Text | WssOpcode::Binary | WssOpcode::Continuation => {
                        if let Some(handler) = on_message
                            && let Ok(Some(reply)) = std::panic::catch_unwind(
                                std::panic::AssertUnwindSafe(|| {
                                    handler(client_id, frame.opcode, &frame.payload)
                                }),
                            )
                        {
                            let encoded = codec.encode(&reply, None);
                            if stream.write_all(&encoded).await.is_err()
                                || stream.flush().await.is_err()
                            {
                                return SessionAction::Terminate;
                            }
                        }
                    }
                }
            }
            Err(WssError::Incomplete) => return SessionAction::Continue,
            Err(err) => {
                let code = match err {
                    WssError::InvalidPayloadData => 1007,
                    WssError::MessageTooBig => 1009,
                    WssError::ProtocolError | WssError::Incomplete | _ => 1002,
                };
                let bytes = close_frame_bytes(codec, code, b"protocol error");
                let _ = stream.write_all(&bytes).await;
                let _ = stream.flush().await;
                return SessionAction::Terminate;
            }
        }
    }
}

/// Runs the bidirectional WebSocket frame loop after sending `101 Switching Protocols`.
pub(crate) async fn run_wss_session<S>(
    stream: &mut S,
    gateway: Arc<WssGateway>,
    client_id: String,
    cancellation: CancellationToken,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut rx = gateway.register_live(&client_id);
    let on_message = gateway.on_message();
    let _guard = LiveSessionGuard {
        gateway: Arc::clone(&gateway),
        client_id: client_id.clone(),
    };
    let codec = WssFrameCodec::new(WssRole::Server, gateway.max_frame_bytes());
    let mut read_buf = Vec::new();
    let mut tmp = [0_u8; 4_096];

    loop {
        tokio::select! {
            read_res = stream.read(&mut tmp) => {
                match read_res {
                    Ok(0) | Err(_) => break,
                    Ok(read) => {
                        read_buf.extend_from_slice(&tmp[..read]);
                        if matches!(
                            process_decoded_buffer(
                                stream,
                                &codec,
                                &mut read_buf,
                                gateway.as_ref(),
                                &client_id,
                                on_message.as_ref(),
                            ).await,
                            SessionAction::Terminate
                        ) {
                            break;
                        }
                    }
                }
            }
            outbound = rx.recv() => {
                match outbound {
                    Some(WssOutbound::RawFrame(bytes)) => {
                        if stream.write_all(&bytes).await.is_err() || stream.flush().await.is_err() {
                            break;
                        }
                    }
                    Some(WssOutbound::Close(bytes)) => {
                        let _ = stream.write_all(&bytes).await;
                        let _ = stream.flush().await;
                        let _ = stream.shutdown().await;
                        break;
                    }
                    None => break,
                }
            }
            () = wait_cancelled(&cancellation) => {
                let bytes = close_frame_bytes(&codec, 1001, b"going away");
                let _ = stream.write_all(&bytes).await;
                let _ = stream.flush().await;
                let _ = stream.shutdown().await;
                break;
            }
        }
    }
}
