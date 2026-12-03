//! Broadcast `RoomHub` (bounded, `PubSubPort`, live revocation) and `WssClient`.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;

use orion_contracts::{DomainError, PubSubPort};
use orion_resilience::{BandwidthQuota, RateLimiter, ReconnectStateMachine};

use crate::codec::{WssError, WssFrame, WssFrameCodec, WssOpcode, WssRole};

mod session_quota;

/// Default heartbeat timeout for outbound reconnect liveness.
const DEFAULT_RECONNECT_STALE_TIMEOUT_MS: u64 = 30_000;
const DEFAULT_SESSION_FRAME_LIMIT: u32 = 300;
const DEFAULT_SESSION_FRAME_WINDOW_MS: u64 = 60_000;
const DEFAULT_SESSION_BYTES_PER_SEC: u64 = 65_536;

#[derive(Debug, Clone)]
struct ClientSession {
    subject_id: String,
    issued_at_unix: u64,
    last_pong_ms: u64,
    frame_limiter: RateLimiter,
    byte_quota: BandwidthQuota,
}

/// In-memory pub/sub room hub with bounded per-client inboxes, slow-consumer eviction, and live revocation.
#[derive(Debug)]
pub struct RoomHub {
    rooms: BTreeMap<String, BTreeSet<String>>,
    inbox: BTreeMap<String, VecDeque<Vec<u8>>>,
    sessions: BTreeMap<String, ClientSession>,
    max_inbox_per_client: usize,
    session_frame_limit: u32,
    session_frame_window_ms: u64,
    session_bytes_per_sec: u64,
}

impl Default for RoomHub {
    fn default() -> Self {
        Self::new()
    }
}

impl RoomHub {
 /// Creates a [`RoomHub`] with a 128-message bounded inbox per client.
    pub fn new() -> Self {
        Self::with_capacity(128)
    }

 /// Creates a [`RoomHub`] with an explicit per-client inbox capacity.
    pub fn with_capacity(max_inbox_per_client: usize) -> Self {
        Self {
            rooms: BTreeMap::new(),
            inbox: BTreeMap::new(),
            sessions: BTreeMap::new(),
            max_inbox_per_client: max_inbox_per_client.max(1),
            session_frame_limit: DEFAULT_SESSION_FRAME_LIMIT,
            session_frame_window_ms: DEFAULT_SESSION_FRAME_WINDOW_MS,
            session_bytes_per_sec: DEFAULT_SESSION_BYTES_PER_SEC,
        }
    }

 /// Sets the per-session frame and byte quotas for future bound sessions.
 ///
 /// # Examples
 ///
 /// ```
 /// use orion_transport_wss::RoomHub;
 ///
 /// let hub = RoomHub::new().with_session_frame_quota(10, 1_000, 4_096);
 /// let _ = hub;
 /// ```
 #[must_use]
    pub const fn with_session_frame_quota(
        mut self,
        limit: u32,
        window_ms: u64,
        bytes_per_sec: u64,
    ) -> Self {
        self.session_frame_limit = limit;
        self.session_frame_window_ms = window_ms;
        self.session_bytes_per_sec = bytes_per_sec;
        self
    }

 /// Joins `client_id` to `room`.
    pub fn join(&mut self, room: &str, client_id: &str) {
        self.rooms
            .entry(String::from(room))
            .or_default()
            .insert(String::from(client_id));
    }

 /// Registers authenticated session metadata for live revocation.
    pub fn bind_session(&mut self, client_id: &str, subject_id: &str, issued_at_unix: u64) {
        self.sessions.insert(
            String::from(client_id),
            ClientSession {
                subject_id: String::from(subject_id),
                issued_at_unix,
                last_pong_ms: issued_at_unix,
                frame_limiter: RateLimiter::new(self.session_frame_limit, self.session_frame_window_ms),
                byte_quota: BandwidthQuota::new(self.session_bytes_per_sec),
            },
        );
    }

    /// Records a `Pong` received from `client_id` at `now_ms`.
    pub fn observe_pong(&mut self, client_id: &str, now_ms: u64) {
        if let Some(session) = self.sessions.get_mut(client_id) {
            session.last_pong_ms = now_ms;
        }
    }

    /// Emits due `Ping` frames and closes sessions without a timely `Pong`.
    pub fn keepalive_tick(
        &mut self,
        now_ms: u64,
        ping_interval_ms: u64,
        stale_timeout_ms: u64,
    ) -> Vec<(String, Vec<u8>)> {
        let due: Vec<(String, u64)> = self
            .sessions
            .iter()
            .filter(|(_, session)| now_ms.saturating_sub(session.last_pong_ms) >= ping_interval_ms)
            .map(|(client_id, session)| (client_id.clone(), session.last_pong_ms))
            .collect();
        let codec = WssFrameCodec::new(WssRole::Server, 125);
        let mut frames = Vec::with_capacity(due.len());
        for (client_id, last_pong) in due {
            if now_ms.saturating_sub(last_pong) >= stale_timeout_ms {
                self.remove_client(&client_id);
                frames.push((
                    client_id,
                    codec.encode(&close_frame(1001, b"keepalive timeout"), None),
                ));
            } else {
                frames.push((
                    client_id,
                    codec.encode(
                        &WssFrame {
                            fin: true,
                            opcode: WssOpcode::Ping,
                            payload: Vec::new(),
                        },
                        None,
                    ),
                ));
            }
        }
        frames
    }

 /// Leaves `room`.
    pub fn leave(&mut self, room: &str, client_id: &str) {
        if let Some(members) = self.rooms.get_mut(room) {
            members.remove(client_id);
        }
    }

 /// Broadcasts `payload` to every member of `room`, evicting slow consumers whose inbox overflows.
    pub fn broadcast(&mut self, room: &str, payload: &[u8]) -> usize {
        let Some(members) = self.rooms.get(room) else {
            return 0;
        };
        let mut delivered = 0_usize;
        let mut evicted = Vec::new();
        for member in members {
            let queue = self.inbox.entry(member.clone()).or_default();
            if queue.len() >= self.max_inbox_per_client {
                evicted.push(member.clone());
                continue;
            }
            queue.push_back(payload.to_vec());
            delivered += 1;
        }
        for slow_id in evicted {
            self.remove_client(&slow_id);
        }
        delivered
    }

 /// Broadcasts locally and publishes onto an external [`PubSubPort`] for multi-node fanout.
 ///
 /// # Errors
 ///
 /// Returns [`DomainError`] if `pubsub.publish` fails.
    pub async fn broadcast_distributed(
        &mut self,
        room: &str,
        payload: &[u8],
        pubsub: &dyn PubSubPort,
    ) -> Result<usize, DomainError> {
        let count = self.broadcast(room, payload);
        pubsub.publish(room, payload).await?;
        Ok(count)
    }

 /// Revokes active connections belonging to `subject_id` issued before `valid_after_unix`.
 ///
 /// Returns the evicted `(client_id, close_frame_bytes)` pairs.
    pub fn revoke_subject(
        &mut self,
        subject_id: &str,
        valid_after_unix: u64,
    ) -> Vec<(String, Vec<u8>)> {
        let codec = WssFrameCodec::new(WssRole::Server, 125);
        let targets: Vec<String> = self
            .sessions
            .iter()
            .filter_map(|(cid, sess)| {
                if sess.subject_id == subject_id && sess.issued_at_unix < valid_after_unix {
                    Some(cid.clone())
                } else {
                    None
                }
            })
            .collect();
        let mut closed = Vec::with_capacity(targets.len());
        for cid in targets {
            self.remove_client(&cid);
            let frame = codec.encode(&close_frame(1008, b"session revoked"), None);
            closed.push((cid, frame));
        }
        closed
    }

 /// Emits `1001 Going Away` close frames for all active sessions during graceful shutdown.
    pub fn shutdown_drain(&mut self) -> Vec<(String, Vec<u8>)> {
        let codec = WssFrameCodec::new(WssRole::Server, 125);
        let mut all_clients: BTreeSet<String> = self.sessions.keys().cloned().collect();
        for members in self.rooms.values() {
            for m in members {
                all_clients.insert(m.clone());
            }
        }
        let mut frames = Vec::with_capacity(all_clients.len());
        for cid in all_clients {
            self.remove_client(&cid);
            frames.push((cid, codec.encode(&close_frame(1001, b"going away"), None)));
        }
        frames
    }

 /// Drains queued messages for `client_id`.
    pub fn drain_client(&mut self, client_id: &str) -> Vec<Vec<u8>> {
        self.inbox
            .remove(client_id)
            .map(|q| q.into_iter().collect())
            .unwrap_or_default()
    }

    fn remove_client(&mut self, client_id: &str) {
        self.sessions.remove(client_id);
        self.inbox.remove(client_id);
        for members in self.rooms.values_mut() {
            members.remove(client_id);
        }
    }
}

fn close_frame(code: u16, reason: &[u8]) -> WssFrame {
    let mut payload = Vec::with_capacity(2 + reason.len());
    payload.extend_from_slice(&code.to_be_bytes());
    payload.extend_from_slice(reason);
    WssFrame {
        fin: true,
        opcode: WssOpcode::Close,
        payload,
    }
}

/// Outbound WebSocket client framing, keepalive `Pong`, `1001` close, and reconnect state machine.
#[derive(Debug, Clone, Copy)]
pub struct WssClient {
    codec: WssFrameCodec,
    reconnect: ReconnectStateMachine,
    reconnect_stale_timeout_ms: u64,
}

impl WssClient {
 /// Creates a [`WssClient`].
    pub const fn new(
        max_frame_bytes: usize,
        base_delay_ms: u64,
        max_delay_ms: u64,
        max_attempts: u32,
    ) -> Self {
        Self {
            codec: WssFrameCodec::new(WssRole::Client, max_frame_bytes),
            reconnect: ReconnectStateMachine::new(base_delay_ms, max_delay_ms, max_attempts),
            reconnect_stale_timeout_ms: DEFAULT_RECONNECT_STALE_TIMEOUT_MS,
        }
    }

 /// Sets the heartbeat timeout used to consider a reconnect stale.
 ///
 /// # Examples
 ///
 /// ```
 /// use orion_transport_wss::WssClient;
 ///
 /// let client = WssClient::new(4_096, 100, 1_000, 3).with_reconnect_stale_timeout_ms(5_000);
 /// assert!(!client.is_reconnect_stale(4_000));
 /// ```
 #[must_use]
    pub const fn with_reconnect_stale_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.reconnect_stale_timeout_ms = timeout_ms;
        self
    }

 /// Encodes a masked client text frame.
    pub fn encode_text(&self, text: &str, mask: [u8; 4]) -> Vec<u8> {
        self.codec.encode(
            &WssFrame {
                fin: true,
                opcode: WssOpcode::Text,
                payload: text.as_bytes().to_vec(),
            },
            Some(mask),
        )
    }

 /// Encodes a masked `Pong` response echoing a server `Ping` payload.
    pub fn encode_pong(&self, payload: &[u8], mask: [u8; 4]) -> Vec<u8> {
        self.codec.encode(
            &WssFrame {
                fin: true,
                opcode: WssOpcode::Pong,
                payload: payload.to_vec(),
            },
            Some(mask),
        )
    }

 /// Encodes a masked `1001 Going Away` close frame.
    pub fn encode_close_going_away(&self, mask: [u8; 4]) -> Vec<u8> {
        self.codec.encode(&close_frame(1001, b"closing"), Some(mask))
    }

 /// Answers a server `Ping` with a masked `Pong` carrying the same payload.
 ///
 /// Returns `None` when `bytes` do not decode to a `Ping` frame; the socket
 /// read loop itself stays with the consumer (Sans-IO boundary).
    #[must_use]
    pub fn answer_ping(&self, bytes: &[u8], mask: [u8; 4]) -> Option<Vec<u8>> {
        let (frame, _) = self.decode_server_frame(bytes).ok()?;
        if frame.opcode == WssOpcode::Ping {
            Some(self.encode_pong(&frame.payload, mask))
        } else {
            None
        }
    }

 /// Decodes an unmasked server frame.
 ///
 /// # Errors
 ///
 /// Returns [`WssError`] on malformed, masked server, or oversized frames.
    pub fn decode_server_frame(&self, bytes: &[u8]) -> Result<(WssFrame, usize), WssError> {
        self.codec.decode(bytes)
    }

 /// Advances reconnect backoff.
    pub const fn next_reconnect_delay_ms(&mut self) -> Option<u64> {
        self.reconnect.next_delay_ms()
    }

 /// Returns `true` while the reconnect policy still allows another attempt.
    pub const fn has_reconnect_budget(&self) -> bool {
        self.reconnect.has_budget()
    }

 /// Resets reconnect backoff after a healthy connection.
    pub const fn reset_reconnect(&mut self) {
        self.reconnect.reset();
    }

 /// Advances reconnect backoff with jitter supplied by the host's entropy port.
 ///
 /// # Examples
 ///
 /// ```
 /// use orion_contracts::EntropySource;
 /// use orion_transport_wss::WssClient;
 ///
 /// struct Seeded;
 /// impl EntropySource for Seeded {
 ///     fn fill_bytes(&mut self, dest: &mut [u8]) {
 ///         for byte in dest { *byte = 7; }
 ///     }
 /// }
 /// let mut client = WssClient::new(4_096, 100, 1_000, 3);
 /// assert!(client.next_reconnect_delay_with_jitter_ms(&mut Seeded).is_some());
 /// ```
    pub fn next_reconnect_delay_with_jitter_ms(
        &mut self,
        entropy: &mut impl orion_contracts::EntropySource,
    ) -> Option<u64> {
        self.reconnect.next_delay_with_jitter_ms(entropy)
    }

 /// Suspends reconnection while the circuit breaker is open.
 ///
 /// The budget stays frozen until [`Self::reset_reconnect`] is called when the
 /// breaker closes again.
 ///
 /// # Examples
 ///
 /// ```
 /// use orion_transport_wss::WssClient;
 ///
 /// let mut client = WssClient::new(4_096, 100, 1_000, 1);
 /// client.note_breaker_open();
 /// assert!(!client.has_reconnect_budget());
 /// ```
    pub const fn note_breaker_open(&mut self) {
        self.reconnect.note_breaker_open();
    }

 /// Records a remote heartbeat for reconnect liveness.
 ///
 /// # Examples
 ///
 /// ```
 /// use orion_transport_wss::WssClient;
 ///
 /// let mut client = WssClient::new(4_096, 100, 1_000, 3);
 /// client.note_heartbeat(1_000);
 /// assert!(!client.is_reconnect_stale(2_000));
 /// ```
    pub const fn note_heartbeat(&mut self, now_ms: u64) {
        self.reconnect.note_heartbeat(now_ms);
    }

 /// Returns `true` once a reconnect heartbeat has been recorded.
 ///
 /// # Examples
 ///
 /// ```
 /// use orion_transport_wss::WssClient;
 ///
 /// let mut client = WssClient::new(4_096, 100, 1_000, 3);
 /// assert!(!client.has_reconnect_heartbeat());
 /// client.note_heartbeat(1_000);
 /// assert!(client.has_reconnect_heartbeat());
 /// ```
 #[must_use]
    pub const fn has_reconnect_heartbeat(&self) -> bool {
        self.reconnect.has_heartbeat()
    }

 /// Returns `true` when the recorded heartbeat is older than the timeout.
 ///
 /// # Examples
 ///
 /// ```
 /// use orion_transport_wss::WssClient;
 ///
 /// let client = WssClient::new(4_096, 100, 1_000, 3);
 /// assert!(!client.is_reconnect_stale(0));
 /// ```
 #[must_use]
    pub const fn is_reconnect_stale(&self, now_ms: u64) -> bool {
        self.reconnect
            .is_stale(now_ms, self.reconnect_stale_timeout_ms)
    }
}
