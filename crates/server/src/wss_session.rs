//! Live WebSocket socket loop bridging RFC 6455 connections to `WssGateway`.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use orion_contracts::{CancellationToken, DomainError};
use orion_transport_wss::{WssError, WssFrame, WssFrameCodec, WssOpcode, WssRole};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::http_server::{HttpRequest, wait_cancelled};
use crate::wss_gateway::WssGateway;
use crate::wss_hooks::{
    WsErrorHandler, WssDisconnectHandler, WssDisconnectReason, WssSessionError,
    invoke_error_handler, invoke_on_connect, invoke_on_disconnect,
};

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
    on_disconnect: Option<WssDisconnectHandler>,
    reason: WssDisconnectReason,
}

impl Drop for LiveSessionGuard {
    fn drop(&mut self) {
        self.gateway.unregister_live(&self.client_id);
        invoke_on_disconnect(self.on_disconnect.as_ref(), &self.client_id, self.reason);
    }
}

#[derive(Clone, Copy)]
enum WriteOutcome {
    Ok,
    Timeout,
    IoError,
}

async fn write_frame_bounded<S: tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    bytes: &[u8],
    timeout: Duration,
) -> WriteOutcome {
    let write_and_flush = async {
        stream.write_all(bytes).await?;
        stream.flush().await
    };
    match tokio::time::timeout(timeout, write_and_flush).await {
        Ok(Ok(())) => WriteOutcome::Ok,
        Ok(Err(_)) => WriteOutcome::IoError,
        Err(_) => WriteOutcome::Timeout,
    }
}

fn write_failure_reason(
    outcome: WriteOutcome,
    ctx: &FrameDispatchCtx<'_>,
) -> Option<WssDisconnectReason> {
    match outcome {
        WriteOutcome::Ok => None,
        WriteOutcome::Timeout => {
            let _ = invoke_error_handler(
                ctx.error_handler,
                ctx.client_id,
                &WssSessionError::WriteTimeout,
            );
            Some(WssDisconnectReason::WriteTimeout)
        }
        WriteOutcome::IoError => {
            let _ = invoke_error_handler(ctx.error_handler, ctx.client_id, &WssSessionError::Io);
            Some(WssDisconnectReason::IoError)
        }
    }
}

async fn close_and_shutdown_bounded<S: tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    bytes: &[u8],
    timeout: Duration,
) {
    let _ = tokio::time::timeout(timeout, stream.write_all(bytes)).await;
    let _ = tokio::time::timeout(timeout, stream.flush()).await;
    let _ = tokio::time::timeout(timeout, stream.shutdown()).await;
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
    Continue { decoded_any: bool },
    Terminate(WssDisconnectReason),
}

struct FrameDispatchCtx<'a> {
    codec: &'a WssFrameCodec,
    gateway: &'a WssGateway,
    client_id: &'a str,
    on_message: Option<&'a WssMessageHandler>,
    async_dispatcher: Option<&'a crate::wss_async_handler::WssAsyncDispatcher>,
    error_handler: Option<&'a WsErrorHandler>,
    write_timeout: Duration,
}

async fn process_decoded_buffer<S: tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    buf: &mut Vec<u8>,
    ctx: &FrameDispatchCtx<'_>,
) -> SessionAction {
    let mut decoded_any = false;
    loop {
        match ctx.codec.decode(buf) {
            Ok((frame, consumed)) => {
                decoded_any = true;
                buf.drain(..consumed);
                let payload_len = u64::try_from(frame.payload.len()).unwrap_or(u64::MAX);
                if ctx
                    .gateway
                    .admit_client_frame(ctx.client_id, payload_len, unix_now_ms())
                    .is_err()
                {
                    let bytes = invoke_error_handler(
                        ctx.error_handler,
                        ctx.client_id,
                        &WssSessionError::QuotaExceeded,
                    )
                    .map_or_else(
                        || close_frame_bytes(ctx.codec, 1008, b"quota exceeded"),
                        |override_frame| ctx.codec.encode(&override_frame, None),
                    );
                    close_and_shutdown_bounded(stream, &bytes, ctx.write_timeout).await;
                    return SessionAction::Terminate(WssDisconnectReason::QuotaExceeded);
                }
                match frame.opcode {
                    WssOpcode::Ping => {
                        let pong = ctx.codec.encode(
                            &WssFrame {
                                fin: true,
                                opcode: WssOpcode::Pong,
                                payload: frame.payload,
                            },
                            None,
                        );
                        let outcome = write_frame_bounded(stream, &pong, ctx.write_timeout).await;
                        if let Some(reason) = write_failure_reason(outcome, ctx) {
                            return SessionAction::Terminate(reason);
                        }
                    }
                    WssOpcode::Pong => {
                        ctx.gateway.observe_pong(ctx.client_id, unix_now_ms());
                    }
                    WssOpcode::Close => {
                        let ack = close_frame_bytes(ctx.codec, 1000, b"");
                        close_and_shutdown_bounded(stream, &ack, ctx.write_timeout).await;
                        return SessionAction::Terminate(WssDisconnectReason::Normal);
                    }
                    WssOpcode::Text | WssOpcode::Binary | WssOpcode::Continuation => {
                        if let Some(reason) =
                            dispatch_data_frame(stream, frame.opcode, frame.payload, ctx).await
                        {
                            return SessionAction::Terminate(reason);
                        }
                    }
                }
            }
            Err(WssError::Incomplete) => return SessionAction::Continue { decoded_any },
            Err(err) => {
                let code = match err {
                    WssError::InvalidPayloadData => 1007,
                    WssError::MessageTooBig => 1009,
                    WssError::ProtocolError | WssError::Incomplete | _ => 1002,
                };
                let bytes = invoke_error_handler(
                    ctx.error_handler,
                    ctx.client_id,
                    &WssSessionError::Decode(err),
                )
                .map_or_else(
                    || close_frame_bytes(ctx.codec, code, b"protocol error"),
                    |f| ctx.codec.encode(&f, None),
                );
                close_and_shutdown_bounded(stream, &bytes, ctx.write_timeout).await;
                return SessionAction::Terminate(WssDisconnectReason::ProtocolError);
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
    let error_handler = gateway.error_handler();
    let write_timeout = gateway.write_timeout();
    let incomplete_timeout = gateway.incomplete_frame_timeout();
    let async_dispatcher = gateway.async_handler().and_then(|(handler, config)| {
        gateway.live_sender(&client_id).map(|out_tx| {
            crate::wss_async_handler::WssAsyncDispatcher::spawn(
                client_id.clone(),
                handler,
                config,
                out_tx,
                gateway.max_frame_bytes(),
                &cancellation,
            )
        })
    });
    let mut guard = LiveSessionGuard {
        gateway: Arc::clone(&gateway),
        client_id: client_id.clone(),
        on_disconnect: gateway.on_disconnect(),
        reason: WssDisconnectReason::ServerShutdown,
    };
    invoke_on_connect(gateway.on_connect().as_ref(), &client_id);
    let codec = WssFrameCodec::new(WssRole::Server, gateway.max_frame_bytes());
    let dispatch_ctx = FrameDispatchCtx {
        codec: &codec,
        gateway: gateway.as_ref(),
        client_id: &client_id,
        on_message: on_message.as_ref(),
        async_dispatcher: async_dispatcher.as_ref(),
        error_handler: error_handler.as_ref(),
        write_timeout,
    };
    let mut read_buf = Vec::new();
    let mut tmp = [0_u8; 4_096];
    let mut incomplete_since: Option<tokio::time::Instant> = None;

    loop {
        tokio::select! {
            read_res = stream.read(&mut tmp) => {
                match read_res {
                    Ok(0) => {
                        guard.reason = WssDisconnectReason::PeerClosed;
                        break;
                    }
                    Err(_) => {
                        guard.reason = WssDisconnectReason::IoError;
                        break;
                    }
                    Ok(read) => {
                        read_buf.extend_from_slice(&tmp[..read]);
                        match process_decoded_buffer(stream, &mut read_buf, &dispatch_ctx).await {
                            SessionAction::Continue { decoded_any } => {
                                if read_buf.is_empty() {
                                    incomplete_since = None;
                                } else if decoded_any || incomplete_since.is_none() {
                                    incomplete_since = Some(tokio::time::Instant::now());
                                }
                            }
                            SessionAction::Terminate(reason) => {
                                guard.reason = reason;
                                break;
                            }
                        }
                    }
                }
            }
            () = async {
                match incomplete_since {
                    Some(started) => tokio::time::sleep_until(started + incomplete_timeout).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                handle_incomplete_timeout(stream, &dispatch_ctx).await;
                guard.reason = WssDisconnectReason::IncompleteFrameTimeout;
                break;
            }
            outbound = rx.recv() => {
                if let Some(reason) = handle_outbound_msg(stream, outbound, &dispatch_ctx).await {
                    guard.reason = reason;
                    break;
                }
            }
            () = wait_cancelled(&cancellation) => {
                let bytes = close_frame_bytes(&codec, 1001, b"going away");
                close_and_shutdown_bounded(stream, &bytes, write_timeout).await;
                guard.reason = WssDisconnectReason::ServerShutdown;
                break;
            }
        }
    }
}

async fn dispatch_data_frame<S: tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    opcode: WssOpcode,
    payload: Vec<u8>,
    ctx: &FrameDispatchCtx<'_>,
) -> Option<WssDisconnectReason> {
    if let Some(dispatcher) = ctx.async_dispatcher {
        if let Err(close_code) = dispatcher.try_submit(opcode, payload) {
            let bytes = invoke_error_handler(
                ctx.error_handler,
                ctx.client_id,
                &WssSessionError::Overloaded,
            )
            .map_or_else(
                || close_frame_bytes(ctx.codec, close_code, b"overloaded"),
                |f| ctx.codec.encode(&f, None),
            );
            close_and_shutdown_bounded(stream, &bytes, ctx.write_timeout).await;
            return Some(WssDisconnectReason::Overloaded);
        }
    } else if let Some(handler) = ctx.on_message {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            handler(ctx.client_id, opcode, &payload)
        })) {
            Ok(Some(reply)) => {
                let encoded = ctx.codec.encode(&reply, None);
                let outcome = write_frame_bounded(stream, &encoded, ctx.write_timeout).await;
                if let Some(reason) = write_failure_reason(outcome, ctx) {
                    return Some(reason);
                }
            }
            Ok(None) => {}
            Err(_) => {
                if let Some(override_frame) = invoke_error_handler(
                    ctx.error_handler,
                    ctx.client_id,
                    &WssSessionError::HandlerPanic,
                ) {
                    let is_close = override_frame.opcode == WssOpcode::Close;
                    let encoded = ctx.codec.encode(&override_frame, None);
                    if is_close {
                        close_and_shutdown_bounded(stream, &encoded, ctx.write_timeout).await;
                        return Some(WssDisconnectReason::Normal);
                    }
                    let outcome = write_frame_bounded(stream, &encoded, ctx.write_timeout).await;
                    if let Some(reason) = write_failure_reason(outcome, ctx) {
                        return Some(reason);
                    }
                }
            }
        }
    }
    None
}

async fn handle_incomplete_timeout<S: tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    ctx: &FrameDispatchCtx<'_>,
) {
    let bytes = invoke_error_handler(
        ctx.error_handler,
        ctx.client_id,
        &WssSessionError::IncompleteFrameTimeout,
    )
    .map_or_else(
        || close_frame_bytes(ctx.codec, 1008, b"incomplete frame timeout"),
        |f| ctx.codec.encode(&f, None),
    );
    close_and_shutdown_bounded(stream, &bytes, ctx.write_timeout).await;
}

async fn handle_outbound_msg<S: tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    outbound: Option<WssOutbound>,
    ctx: &FrameDispatchCtx<'_>,
) -> Option<WssDisconnectReason> {
    match outbound {
        Some(WssOutbound::RawFrame(bytes)) => {
            let outcome = write_frame_bounded(stream, &bytes, ctx.write_timeout).await;
            write_failure_reason(outcome, ctx)
        }
        Some(WssOutbound::Close(bytes)) => {
            close_and_shutdown_bounded(stream, &bytes, ctx.write_timeout).await;
            Some(WssDisconnectReason::Normal)
        }
        None => Some(WssDisconnectReason::ServerShutdown),
    }
}
