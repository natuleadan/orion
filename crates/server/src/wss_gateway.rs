//! Opt-in WebSocket upgrade gateway: fail-closed handshake dispatch and hub lifecycle bridge.

use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write as _;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use orion_contracts::{CancellationToken, DomainError, ErrorKind};
use orion_transport_wss::{
    HandshakePolicy, RoomHub, WssFrame, WssOpcode,
    parse_h1_upgrade_request, parse_h2_connect_request,
};

use crate::http_server::HttpRequest;
use crate::wss_session::{WssMessageHandler, WssOutbound};

const MAX_OUTBOX_FRAMES: usize = 64;
const KEEPALIVE_INTERVAL_MS: u64 = 23_000;
const KEEPALIVE_TIMEOUT_MS: u64 = 60_000;
const KEEPALIVE_TICK_MS: u64 = 250;
const DEFAULT_WSS_WRITE_TIMEOUT_MS: u64 = 10_000;
const DEFAULT_WSS_INCOMPLETE_FRAME_TIMEOUT_MS: u64 = 10_000;

/// Rendered production upgrade response with raw HTTP wire bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WssUpgrade {
    /// HTTP status (`101` for RFC 6455, `200` for RFC 8441).
    pub status: u16,
    /// Raw HTTP response head.
    pub body: Vec<u8>,
    /// Headers used by the server to select the raw upgrade write path.
    pub headers: BTreeMap<String, String>,
}

/// Fail-closed WSS upgrade dispatch and production `RoomHub` lifecycle bridge.
pub struct WssGateway {
    policy: HandshakePolicy,
    hub: Arc<Mutex<RoomHub>>,
    outbox: Mutex<VecDeque<(String, Vec<u8>)>>,
    live: Mutex<BTreeMap<String, tokio::sync::mpsc::Sender<WssOutbound>>>,
    default_room: Option<String>,
    on_message: Option<WssMessageHandler>,
    async_handler: Option<(crate::wss_async_handler::WssAsyncMessageHandler, crate::wss_async_handler::WssAsyncHandlerConfig)>,
    on_connect: Option<crate::wss_hooks::WssConnectHandler>,
    on_disconnect: Option<crate::wss_hooks::WssDisconnectHandler>,
    error_handler: Option<crate::wss_hooks::WsErrorHandler>,
    max_outbox_frames: usize, keepalive_interval_ms: u64, keepalive_timeout_ms: u64, max_frame_bytes: usize,
    write_timeout_ms: u64, incomplete_frame_timeout_ms: u64,
    allow_anonymous_upgrade: bool,
}

impl std::fmt::Debug for WssGateway {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WssGateway").field("policy", &self.policy).field("default_room", &self.default_room).finish_non_exhaustive()
    }
}
impl WssGateway {
    /// Creates a gateway over a shared room hub with an explicit origin policy.
    #[must_use]
    pub fn new(policy: HandshakePolicy, hub: Arc<Mutex<RoomHub>>) -> Self {
        Self { policy, hub, outbox: Mutex::new(VecDeque::new()), live: Mutex::new(BTreeMap::new()), default_room: None, on_message: None, async_handler: None, on_connect: None, on_disconnect: None, error_handler: None, max_outbox_frames: MAX_OUTBOX_FRAMES, keepalive_interval_ms: KEEPALIVE_INTERVAL_MS, keepalive_timeout_ms: KEEPALIVE_TIMEOUT_MS, max_frame_bytes: crate::wss_session::DEFAULT_MAX_WSS_FRAME_BYTES, write_timeout_ms: DEFAULT_WSS_WRITE_TIMEOUT_MS, incomplete_frame_timeout_ms: DEFAULT_WSS_INCOMPLETE_FRAME_TIMEOUT_MS, allow_anonymous_upgrade: false }
    }

    /// Opts in to anonymous upgrades when an `AuthRouter` is configured.
    #[must_use]
    pub const fn with_anonymous_upgrade(mut self) -> Self {
        self.allow_anonymous_upgrade = true;
        self
    }

    /// Returns whether anonymous upgrades are explicitly allowed.
    #[must_use]
    pub const fn allows_anonymous_upgrade(&self) -> bool {
        self.allow_anonymous_upgrade
    }

    /// Joins every newly upgraded WebSocket client into `room`.
    #[must_use] pub fn with_default_room(mut self, room: impl Into<String>) -> Self { self.default_room = Some(room.into()); self }
    /// Sets the per-session outbound queue depth (default 64).
    #[must_use] pub fn with_max_outbox_frames(mut self, frames: usize) -> Self { self.max_outbox_frames = frames.max(1); self }
    /// Sets the keepalive ping interval in milliseconds (default 23s).
    #[must_use] pub fn with_keepalive_interval_ms(mut self, ms: u64) -> Self { self.keepalive_interval_ms = ms; self }
    /// Sets the keepalive stale-session timeout in milliseconds (default 60s).
    #[must_use] pub fn with_keepalive_timeout_ms(mut self, ms: u64) -> Self { self.keepalive_timeout_ms = ms; self }
    /// Sets the maximum frame bytes for live sessions (default 64 KiB).
    #[must_use] pub fn with_max_frame_bytes(mut self, bytes: usize) -> Self { self.max_frame_bytes = bytes; self }
    /// Sets the per-frame socket write/flush timeout in milliseconds (default 10s, floor 1ms).
    #[must_use] pub fn with_write_timeout_ms(mut self, ms: u64) -> Self { self.write_timeout_ms = ms.max(1); self }
    /// Sets the incomplete-frame deadline in milliseconds (default 10s, floor 1ms).
    #[must_use] pub fn with_incomplete_frame_timeout_ms(mut self, ms: u64) -> Self { self.incomplete_frame_timeout_ms = ms.max(1); self }

    /// Installs an opt-in callback invoked once when a live session connects.
    #[must_use]
    pub fn with_on_connect<F>(mut self, handler: F) -> Self
    where
        F: Fn(&str) + Send + Sync + 'static,
    {
        self.on_connect = Some(Arc::new(handler));
        self
    }

    /// Installs an opt-in callback invoked once when a live session disconnects.
    #[must_use]
    pub fn with_on_disconnect<F>(mut self, handler: F) -> Self
    where
        F: Fn(&str, crate::wss_hooks::WssDisconnectReason) + Send + Sync + 'static,
    {
        self.on_disconnect = Some(Arc::new(handler));
        self
    }

    /// Installs an opt-in structured error handler that may supply an override close/error frame.
    #[must_use]
    pub fn with_error_handler<F>(mut self, handler: F) -> Self
    where
        F: Fn(&str, &crate::wss_hooks::WssSessionError) -> Option<WssFrame> + Send + Sync + 'static,
    {
        self.error_handler = Some(Arc::new(handler));
        self
    }

    /// Attaches an inbound message callback for live WebSocket sessions.
    #[must_use]
    pub fn with_on_message<F>(mut self, handler: F) -> Self
    where
        F: Fn(&str, WssOpcode, &[u8]) -> Option<WssFrame> + Send + Sync + 'static,
    {
        self.on_message = Some(Arc::new(handler));
        self
    }

    /// Attaches an opt-in bounded asynchronous message handler with read backpressure.
    #[must_use]
    pub fn with_async_message_handler(
        mut self,
        handler: crate::wss_async_handler::WssAsyncMessageHandler,
        config: crate::wss_async_handler::WssAsyncHandlerConfig,
    ) -> Self {
        self.async_handler = Some((handler, config));
        self
    }

    pub(crate) fn async_handler(
        &self,
    ) -> Option<(crate::wss_async_handler::WssAsyncMessageHandler, crate::wss_async_handler::WssAsyncHandlerConfig)> {
        self.async_handler.as_ref().map(|(h, c)| (Arc::clone(h), *c))
    }

    pub(crate) fn live_sender(&self, client_id: &str) -> Option<tokio::sync::mpsc::Sender<WssOutbound>> {
        self.live.lock().ok().and_then(|map| map.get(client_id).cloned())
    }

    /// Joins `client_id` to `room` in the shared hub.
    pub fn join_room(&self, room: &str, client_id: &str) {
        if let Ok(mut hub) = self.hub.lock() {
            hub.join(room, client_id);
        }
    }

    /// Returns the number of live socket-backed WebSocket sessions currently attached.
    pub fn active_live_sessions(&self) -> usize { self.live.lock().map_or(0, |map| map.len()) }
    pub(crate) const fn max_frame_bytes(&self) -> usize { self.max_frame_bytes }

    /// Returns whether `request` carries a WebSocket upgrade shape.
    #[must_use]
    pub fn is_upgrade_request(&self, request: &HttpRequest) -> bool {
        let upgrade = request.headers.get("upgrade").map_or("", String::as_str);
        let connection = request.headers.get("connection").map_or("", String::as_str);
        let h1 = request.method == "GET"
            && upgrade.eq_ignore_ascii_case("websocket")
            && connection.split(',').any(|t| t.trim().eq_ignore_ascii_case("upgrade"));
        let protocol = request.headers.get(":protocol").map_or("", String::as_str);
        let h2 = request.method == "CONNECT" && protocol.eq_ignore_ascii_case("websocket");
        h1 || h2
    }

    pub(crate) fn on_message(&self) -> Option<WssMessageHandler> {
        self.on_message.clone()
    }

    pub(crate) fn register_live(
        &self,
        client_id: &str,
    ) -> tokio::sync::mpsc::Receiver<WssOutbound> {
        let (tx, rx) = tokio::sync::mpsc::channel(self.max_outbox_frames);
        if let Ok(mut live) = self.live.lock() {
            live.insert(String::from(client_id), tx);
        }
        rx
    }

    pub(crate) fn unregister_live(&self, client_id: &str) {
        if let Ok(mut live) = self.live.lock() {
            live.remove(client_id);
        }
    }

    /// Returns the shared hub so callers can publish frames into rooms.
    pub fn hub(&self) -> &Arc<Mutex<RoomHub>> {
        &self.hub
    }

    /// Dispatches a WebSocket upgrade request, returning `None` for ordinary HTTP.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] with `Forbidden` when the `Origin` is missing or
    /// not allowlisted, or when the upgrade headers are malformed.
    pub fn dispatch_upgrade(
        &self,
        request: &HttpRequest,
        now_ms: u64,
    ) -> Option<Result<WssUpgrade, DomainError>> {
        self.dispatch_upgrade_with_client(request, "", now_ms)
            .map(|res| res.map(|(upgrade, _)| upgrade))
    }

    pub(crate) fn dispatch_upgrade_with_client(
        &self,
        request: &HttpRequest,
        subject: &str,
        now_ms: u64,
    ) -> Option<Result<(WssUpgrade, String), DomainError>> {
        let upgrade = request.headers.get("upgrade").map_or("", String::as_str);
        let connection = request.headers.get("connection").map_or("", String::as_str);
        let h1 = request.method == "GET"
            && upgrade.eq_ignore_ascii_case("websocket")
            && connection.split(',').any(|t| t.trim().eq_ignore_ascii_case("upgrade"));
        let protocol = request.headers.get(":protocol").map_or("", String::as_str);
        let h2 = request.method == "CONNECT" && protocol.eq_ignore_ascii_case("websocket");
        if !h1 && !h2 {
            return None;
        }
        let rejected = || DomainError::new(ErrorKind::Forbidden, "WSS_HANDSHAKE_REJECTED", "websocket handshake rejected");
        let headers = BTreeMap::from([(String::from("upgrade"), String::from("websocket"))]);
        if h1 {
            let mut raw = format!("{} {} HTTP/1.1\r\n", request.method, request.path);
            for (name, value) in &request.headers {
                let _ = write!(raw, "{name}: {value}\r\n");
            }
            raw.push_str("\r\n");
            let Ok(response) = parse_h1_upgrade_request(&raw, &self.policy) else {
                return Some(Err(rejected()));
            };
            let client_id: String = response.accept_key.chars().take(12).collect();
            self.bind_subject(&client_id, subject, now_ms);
            Some(Ok((WssUpgrade { status: 101, body: response.to_http_bytes(), headers }, client_id)))
        } else {
            let offered = request.headers.get("sec-websocket-protocol").map(String::as_str);
            let origin = request.headers.get("origin").map(String::as_str);
            let Ok(response) = parse_h2_connect_request("CONNECT", protocol, origin, offered, &self.policy) else {
                return Some(Err(rejected()));
            };
            let client_id: String = request.path.chars().take(12).collect();
            self.bind_subject(&client_id, subject, now_ms);
            Some(Ok((WssUpgrade { status: response.status, body: response.to_http_bytes(), headers }, client_id)))
        }
    }

    /// Emits due `Ping` frames and closes stale sessions at `now_ms`.
    pub fn tick(&self, now_ms: u64) {
        let frames = match self.hub.lock() {
            Ok(mut hub) => hub.keepalive_tick(now_ms, self.keepalive_interval_ms, self.keepalive_timeout_ms),
            Err(_) => Vec::new(),
        };
        self.push_frames(&frames);
    }

    /// Spawns the production keepalive ticker until cancellation is requested.
    pub fn spawn_keepalive(self: Arc<Self>, cancellation: CancellationToken) {
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = cancellation.wait() => break,
                    () = tokio::time::sleep(Duration::from_millis(KEEPALIVE_TICK_MS)) => {
                        self.tick(unix_now_ms());
                    }
                }
            }
        });
    }

    /// Broadcasts a payload into a room through the shared hub and delivers to live sockets.
    pub fn broadcast(&self, room: &str, payload: &[u8]) -> usize {
        let targets: Vec<String> = match self.hub.lock() {
            Ok(mut hub) => hub.broadcast(room, payload),
            Err(_) => Vec::new(),
        };
        let delivered = targets.len();
        crate::wss_session::deliver_live_broadcast(&self.live, targets, payload, self.max_frame_bytes);
        delivered
    }

    /// Revokes sessions for `subject` issued before `valid_after_unix`.
    pub fn revoke_subject(&self, subject: &str, valid_after_unix: u64) {
        let frames = match self.hub.lock() {
            Ok(mut hub) => hub.revoke_subject(subject, valid_after_unix),
            Err(_) => Vec::new(),
        };
        self.push_frames(&frames);
    }

    /// Sends a proactive non-close reconnect advisory frame to every active session without evicting them.
    ///
    /// Returns the number of targeted active sessions (returns `0` if `payload` exceeds `max_frame_bytes`).
    #[must_use]
    pub fn signal_reconnect(&self, payload: &[u8]) -> usize {
        if payload.len() > self.max_frame_bytes {
            return 0;
        }
        let targets = match self.hub.lock() {
            Ok(hub) => hub.active_client_ids(),
            Err(_) => Vec::new(),
        };
        if targets.is_empty() {
            return 0;
        }
        let codec = orion_transport_wss::WssFrameCodec::new(
            orion_transport_wss::WssRole::Server,
            self.max_frame_bytes,
        );
        let opcode = if std::str::from_utf8(payload).is_ok() {
            orion_transport_wss::WssOpcode::Text
        } else {
            orion_transport_wss::WssOpcode::Binary
        };
        let wire = codec.encode(
            &orion_transport_wss::WssFrame {
                fin: true,
                opcode,
                payload: payload.to_vec(),
            },
            None,
        );
        let frames: Vec<(String, Vec<u8>)> = targets
            .iter()
            .map(|cid| (cid.clone(), wire.clone()))
            .collect();
        self.push_frames(&frames);
        targets.len()
    }

    /// Emits `1001 Going Away` frames for every active session.
    pub fn shutdown_drain(&self) {
        let frames = match self.hub.lock() {
            Ok(mut hub) => hub.shutdown_drain(),
            Err(_) => Vec::new(),
        };
        self.push_frames(&frames);
    }

    /// Returns a snapshot of the bounded frame outbox for delivery and tests.
    pub fn outbox_snapshot(&self) -> Vec<(String, Vec<u8>)> {
        match self.outbox.lock() {
            Ok(outbox) => outbox.iter().cloned().collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Takes the queued frames so the consumer can write them to its sockets.
    pub fn drain_outbox(&self) -> Vec<(String, Vec<u8>)> {
        match self.outbox.lock() {
            Ok(mut outbox) => outbox.drain(..).collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Charges one inbound frame against the client's session quota.
    ///
    /// The host socket loop calls this before decoding a frame; the quota is
    /// per session, so one noisy client cannot starve another.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::sync::{Arc, Mutex};
    ///
    /// use orion_server::WssGateway;
    /// use orion_transport_wss::{HandshakePolicy, RoomHub};
    ///
    /// let hub = Arc::new(Mutex::new(RoomHub::new().with_session_frame_quota(2, 1_000, 4_096)));
    /// hub.lock().expect("lock").bind_session("c1", "u1", 0);
    /// let gateway = WssGateway::new(HandshakePolicy::default(), hub);
    /// assert!(gateway.admit_client_frame("c1", 8, 0).is_ok());
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] with `RateLimited` when the frame window is
    /// exhausted, the client is unbound or the hub lock is poisoned, and with
    /// the bandwidth error when the byte budget is exceeded.
    pub fn admit_client_frame(
        &self,
        client_id: &str,
        byte_len: u64,
        now_ms: u64,
    ) -> Result<(), DomainError> {
        let mut hub = self.hub.lock().map_err(|_err| {
            DomainError::new(ErrorKind::RateLimited, "WSS_HUB_LOCK", "hub lock unavailable")
        })?;
        hub.admit_client_frame(client_id, byte_len, now_ms)
            .map_err(DomainError::from)
    }

    pub(crate) fn write_timeout(&self) -> Duration {
        Duration::from_millis(self.write_timeout_ms.max(1))
    }

    pub(crate) fn incomplete_frame_timeout(&self) -> Duration {
        Duration::from_millis(self.incomplete_frame_timeout_ms.max(1))
    }

    pub(crate) fn on_connect(&self) -> Option<crate::wss_hooks::WssConnectHandler> {
        self.on_connect.clone()
    }

    pub(crate) fn on_disconnect(&self) -> Option<crate::wss_hooks::WssDisconnectHandler> {
        self.on_disconnect.clone()
    }

    pub(crate) fn error_handler(&self) -> Option<crate::wss_hooks::WsErrorHandler> {
        self.error_handler.clone()
    }

    /// Records a `Pong` received by the consumer for `client_id`.
    pub fn observe_pong(&self, client_id: &str, now_ms: u64) {
        if let Ok(mut hub) = self.hub.lock() {
            hub.observe_pong(client_id, now_ms);
        }
    }

    fn bind_subject(&self, client_id: &str, subject: &str, now_ms: u64) {
        if let Ok(mut hub) = self.hub.lock() {
            hub.bind_session(client_id, subject, now_ms);
            if let Some(room) = &self.default_room {
                hub.join(room, client_id);
            }
        }
    }

    fn push_frames(&self, frames: &[(String, Vec<u8>)]) {
        if frames.is_empty() { return; }
        if let Ok(mut outbox) = self.outbox.lock() {
            for frame in frames {
                if outbox.len() >= self.max_outbox_frames { outbox.pop_front(); }
                outbox.push_back(frame.clone());
            }
        }
        crate::wss_session::forward_live_frames(&self.live, frames);
    }
}
fn unix_now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(test)]
#[path = "wss_gateway_tests.rs"]
mod tests;
