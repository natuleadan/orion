//! Room broadcast operations for `RoomHub`.

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;

use orion_contracts::{DomainError, PubSubPort};

use super::RoomHub;

impl RoomHub {
    /// Broadcasts `payload` to every member of `room`, evicting slow consumers whose inbox overflows.
    pub fn broadcast(&mut self, room: &str, payload: &[u8]) -> Vec<String> {
        let Some(members) = self.rooms.get(room) else {
            return Vec::new();
        };
        let mut delivered = Vec::new();
        let mut evicted = Vec::new();
        for member in members {
            let queue = self.inbox.entry(member.clone()).or_default();
            if queue.len() >= self.max_inbox_per_client {
                evicted.push(member.clone());
                continue;
            }
            queue.push_back(payload.to_vec());
            delivered.push(member.clone());
        }
        for slow_id in evicted {
            self.remove_client(&slow_id);
        }
        delivered
    }

    /// Broadcasts to every active session and room member once, in sorted id order.
    pub fn broadcast_all(&mut self, payload: &[u8]) -> Vec<String> {
        let mut all: BTreeSet<String> = self.sessions.keys().cloned().collect();
        for members in self.rooms.values() {
            all.extend(members.iter().cloned());
        }
        let mut delivered = Vec::new();
        for member in all {
            let queue = self.inbox.entry(member.clone()).or_default();
            if queue.len() >= self.max_inbox_per_client {
                self.remove_client(&member);
                continue;
            }
            queue.push_back(payload.to_vec());
            delivered.push(member);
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
    ) -> Result<Vec<String>, DomainError> {
        let delivered = self.broadcast(room, payload);
        pubsub.publish(room, payload).await?;
        Ok(delivered)
    }
}
