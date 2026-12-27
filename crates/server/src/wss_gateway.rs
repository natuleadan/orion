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
    on_message: Option<WssMessageHandler>, max_outbox_frames: usize, keepalive_interval_ms: u64, keepalive_timeout_ms: u64, max_frame_bytes: usize,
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
        Self { policy, hub, outbox: Mutex::new(VecDeque::new()), live: Mutex::new(BTreeMap::new()), default_room: None, on_message: None, max_outbox_frames: MAX_OUTBOX_FRAMES, keepalive_interval_ms: KEEPALIVE_INTERVAL_MS, keepalive_timeout_ms: KEEPALIVE_TIMEOUT_MS, max_frame_bytes: crate::wss_session::DEFAULT_MAX_WSS_FRAME_BYTES }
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

    /// Attaches an inbound message callback for live WebSocket sessions.
    #[must_use]
    pub fn with_on_message<F>(mut self, handler: F) -> Self
    where
        F: Fn(&str, WssOpcode, &[u8]) -> Option<WssFrame> + Send + Sync + 'static,
    {
        self.on_message = Some(Arc::new(handler));
        self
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
            while !cancellation.is_cancelled() {
                tokio::time::sleep(Duration::from_millis(KEEPALIVE_TICK_MS)).await;
                self.tick(unix_now_ms());
            }
        });
    }

    /// Broadcasts a payload into a room through the shared hub and delivers to live sockets.
    pub fn broadcast(&self, room: &str, payload: &[u8]) -> usize {
        let mut delivered = 0_usize;
        let targets: Vec<String> = if let Ok(mut hub) = self.hub.lock() {
            delivered = hub.broadcast(room, payload);
            self.live
                .lock()
                .ok()
                .map(|live| live.keys().filter(|cid| !hub.drain_client(cid).is_empty()).cloned().collect())
                .unwrap_or_default()
        } else {
            Vec::new()
        };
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
mod tests {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    use orion_contracts::ErrorKind;
    use orion_transport_wss::{HandshakePolicy, RoomHub, WssFrameCodec, WssRole};

    use super::WssGateway;

    const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
    const ORIGIN: &str = "https://app.example.test";

    fn request(method: &str, headers: &[(&str, &str)]) -> crate::http_server::HttpRequest {
        crate::http_server::HttpRequest {
            method: String::from(method),
            path: String::from("/ws"),
            headers: headers
                .iter()
                .map(|(name, value)| (String::from(*name), String::from(*value)))
                .collect::<BTreeMap<_, _>>(),
            body: Vec::new(),
            is_http2: false,
        }
    }

    fn gateway() -> WssGateway {
        WssGateway::new(
            HandshakePolicy::new([ORIGIN]),
            Arc::new(Mutex::new(RoomHub::new())),
        )
    }

    fn h1_headers() -> [(&'static str, &'static str); 5] {
        [
            ("upgrade", "websocket"),
            ("connection", "Upgrade"),
            ("sec-websocket-version", "13"),
            ("sec-websocket-key", KEY),
            ("origin", ORIGIN),
        ]
    }

    #[test]
    fn h1_upgrade_renders_101_and_h2_renders_200_without_accept() {
        let gateway = gateway();
        let h1 = gateway
            .dispatch_upgrade(&request("GET", &h1_headers()), 1_000)
            .expect("upgrade")
            .expect("valid");
        assert_eq!(h1.status, 101);
        let head = String::from_utf8_lossy(&h1.body);
        assert!(head.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
        assert!(head.contains("HTTP/1.1 101"));

        let h2 = gateway
            .dispatch_upgrade(
                &request(
                    "CONNECT",
                    &[
                        (":protocol", "websocket"),
                        ("origin", ORIGIN),
                        ("sec-websocket-protocol", "orion.v1"),
                    ],
                ),
                1_000,
            )
            .expect("upgrade")
            .expect("valid");
        assert_eq!(h2.status, 200);
        assert!(!String::from_utf8_lossy(&h2.body).contains("Sec-WebSocket-Accept"));
    }

    #[test]
    fn missing_or_hostile_origin_is_rejected_fail_closed() {
        let gateway = gateway();
        let mut headers = h1_headers();
        headers[4] = ("origin", "https://evil.example.test");
        let hostile = gateway
            .dispatch_upgrade(&request("GET", &headers), 1_000)
            .expect("upgrade")
            .expect_err("hostile origin");
        assert_eq!(hostile.kind(), ErrorKind::Forbidden);
        let mut missing = h1_headers();
        missing[4] = ("origin", "");
        let missing = gateway
            .dispatch_upgrade(&request("GET", &missing), 1_000)
            .expect("upgrade")
            .expect_err("missing origin");
        assert_eq!(missing.code(), "WSS_HANDSHAKE_REJECTED");
    }

    #[test]
    fn ordinary_http_is_ignored() {
        let gateway = gateway();
        assert_eq!(
            gateway.dispatch_upgrade(&request("GET", &[("accept", "application/json")]), 0),
            None
        );
    }

    #[test]
    fn keepalive_tick_pings_then_evicts_stale_session() {
        let gateway = gateway();
        let _h1 = gateway
            .dispatch_upgrade(&request("GET", &h1_headers()), 0)
            .expect("upgrade")
            .expect("valid");
        gateway.tick(20_000);
        assert_eq!(gateway.outbox_snapshot(), Vec::new());
        gateway.tick(23_000);
        let ping = gateway.outbox_snapshot();
        assert_eq!(ping.len(), 1);
        let codec = WssFrameCodec::new(WssRole::Client, 125);
        let (frame, _) = codec.decode(&ping[0].1).expect("ping frame");
        assert_eq!(frame.opcode, orion_transport_wss::WssOpcode::Ping);

        gateway
            .hub()
            .lock()
            .expect("lock")
            .observe_pong(&ping[0].0, 23_000);
        gateway.tick(60_000);
        let repeated = gateway.outbox_snapshot();
        assert_eq!(repeated.len(), 2);
        let (ping_again, _) = codec.decode(&repeated[1].1).expect("second ping");
        assert_eq!(ping_again.opcode, orion_transport_wss::WssOpcode::Ping);
        gateway.tick(83_001);
        let stale = gateway.outbox_snapshot();
        assert_eq!(stale.len(), 3);
        let (frame, _) = codec.decode(&stale[2].1).expect("close frame");
        assert_eq!(frame.opcode, orion_transport_wss::WssOpcode::Close);
        let code = u16::from_be_bytes([frame.payload[0], frame.payload[1]]);
        assert_eq!(code, 1001);
    }

    #[test]
    fn consumer_drains_frames_and_records_pongs() {
        let gateway = gateway();
        gateway.hub().lock().expect("lock").bind_session("c1", "u1", 0);
        gateway.observe_pong("c1", 10_000);
        gateway.tick(23_000);
        assert_eq!(gateway.outbox_snapshot(), Vec::new());
        gateway.tick(33_000);
        let queued = gateway.drain_outbox();
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].0, "c1");
        assert_eq!(gateway.drain_outbox(), Vec::new());
        gateway.revoke_subject("u1", 20_000);
        assert_eq!(gateway.drain_outbox().len(), 1);
    }

    #[test]
    fn revoke_and_shutdown_emit_lifecycle_frames() {
        let gateway = gateway();
        let hub = gateway.hub();
        hub.lock().expect("lock").bind_session("c1", "user-a", 100);
        gateway.revoke_subject("user-a", 150);
        let revoked = gateway.outbox_snapshot();
        assert_eq!(revoked.len(), 1);
        let codec = WssFrameCodec::new(WssRole::Client, 125);
        let (frame, _) = codec.decode(&revoked[0].1).expect("revoke frame");
        assert_eq!(frame.opcode, orion_transport_wss::WssOpcode::Close);
        assert_eq!(u16::from_be_bytes([frame.payload[0], frame.payload[1]]), 1008);

        hub.lock().expect("lock").bind_session("c2", "user-b", 200);
        gateway.shutdown_drain();
        let drained = gateway.outbox_snapshot();
        assert_eq!(drained.len(), 2);
        let (drain_frame, _) = codec.decode(&drained[1].1).expect("drain frame");
        assert_eq!(drain_frame.opcode, orion_transport_wss::WssOpcode::Close);
        assert_eq!(
            u16::from_be_bytes([drain_frame.payload[0], drain_frame.payload[1]]),
            1001
        );
        assert_eq!(gateway.broadcast("none", b"x"), 0);
    }
}
