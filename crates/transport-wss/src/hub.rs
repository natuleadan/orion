//! Broadcast `RoomHub` and `WssClient` with `ReconnectStateMachine`.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use orion_resilience::ReconnectStateMachine;

use crate::codec::{WssFrame, WssFrameCodec, WssOpcode, WssRole};

/// In-memory pub/sub room hub for WebSocket fan-out.
#[derive(Debug, Default)]
pub struct RoomHub {
    rooms: BTreeMap<String, BTreeSet<String>>,
    inbox: BTreeMap<String, Vec<Vec<u8>>>,
}

impl RoomHub {
    /// Creates an empty [`RoomHub`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Joins `client_id` to `room`.
    pub fn join(&mut self, room: &str, client_id: &str) {
        self.rooms
            .entry(String::from(room))
            .or_default()
            .insert(String::from(client_id));
    }

    /// Leaves `room`.
    pub fn leave(&mut self, room: &str, client_id: &str) {
        if let Some(members) = self.rooms.get_mut(room) {
            members.remove(client_id);
        }
    }

    /// Broadcasts `payload` to every member of `room`, returning recipient count.
    pub fn broadcast(&mut self, room: &str, payload: &[u8]) -> usize {
        let Some(members) = self.rooms.get(room) else {
            return 0;
        };
        let mut delivered = 0_usize;
        for member in members {
            self.inbox
                .entry(member.clone())
                .or_default()
                .push(payload.to_vec());
            delivered += 1;
        }
        delivered
    }

    /// Drains queued messages for `client_id`.
    pub fn drain_client(&mut self, client_id: &str) -> Vec<Vec<u8>> {
        self.inbox.remove(client_id).unwrap_or_default()
    }
}

/// Outbound WebSocket client framing and reconnect state machine.
#[derive(Debug, Clone, Copy)]
pub struct WssClient {
    codec: WssFrameCodec,
    reconnect: ReconnectStateMachine,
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
        }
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

    /// Advances reconnect backoff.
    pub const fn next_reconnect_delay_ms(&mut self) -> Option<u64> {
        self.reconnect.next_delay_ms()
    }
}
