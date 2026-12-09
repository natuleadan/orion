//! Bounded replay-window validation for `Last-Event-ID` resumption.

use core::fmt;
use std::collections::VecDeque;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use orion_contracts::CancellationToken;

use crate::error::RestError;

/// Why a replay cursor or its channel was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReplayError {
    /// Cursor is not a `tenant:sequence` pair with a decimal sequence.
    Malformed,
    /// Cursor sequence is no longer retained in the bounded window.
    OutsideWindow,
    /// Cursor is scoped to a tenant other than the stream's tenant.
    WrongTenant,
    /// Client dropped the stream before replay could start.
    SubscriberGone,
}

impl fmt::Display for ReplayError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Malformed => "malformed last-event-id",
            Self::OutsideWindow => "last-event-id outside replay window",
            Self::WrongTenant => "last-event-id belongs to another tenant",
            Self::SubscriberGone => "client disconnected",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for ReplayError {}

impl From<ReplayError> for RestError {
    fn from(error: ReplayError) -> Self {
        match error {
            ReplayError::Malformed => Self::BadRequest("malformed last-event-id"),
            ReplayError::OutsideWindow => Self::Gone,
            ReplayError::WrongTenant => Self::BadRequest("last-event-id belongs to another tenant"),
            ReplayError::SubscriberGone => Self::RequestTimeout,
        }
    }
}

/// Parsed `Last-Event-ID` carrying a tenant scope and a monotone sequence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LastEventId {
    tenant: String,
    sequence: u64,
}

impl LastEventId {
    /// Returns the tenant component of the cursor.
    #[must_use]
    pub fn tenant(&self) -> &str {
        &self.tenant
    }

    /// Returns the sequence component of the cursor.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }
}

impl TryFrom<&str> for LastEventId {
    type Error = ReplayError;

    /// Parses a `tenant:sequence` cursor.
    ///
    /// # Errors
    ///
    /// Returns [`ReplayError::Malformed`] when the tenant is empty, the colon
    /// separator is absent, or the sequence is not a decimal `u64`.
    fn try_from(value: &str) -> Result<Self, Self::Error> {
        let (tenant, digits) = value.split_once(':').ok_or(ReplayError::Malformed)?;
        if tenant.is_empty() {
            return Err(ReplayError::Malformed);
        }
        let sequence = digits.parse::<u64>().ok().ok_or(ReplayError::Malformed)?;
        Ok(Self {
            tenant: tenant.to_owned(),
            sequence,
        })
    }
}

/// Bounded sequence window of retained replay cursors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayWindow {
    entries: VecDeque<(String, u64)>,
    capacity: NonZeroUsize,
}

impl ReplayWindow {
    /// Creates an empty window retaining at most `capacity` cursors.
    #[must_use]
    pub const fn new(capacity: NonZeroUsize) -> Self {
        Self {
            entries: VecDeque::new(),
            capacity,
        }
    }

    /// Records a cursor, evicting the oldest entry when the window is full.
    pub fn record(&mut self, tenant: impl Into<String>, sequence: u64) {
        if self.entries.len() == self.capacity.get() {
            self.entries.pop_front();
        }
        self.entries.push_back((tenant.into(), sequence));
    }

    /// Returns `true` when the tenant/sequence pair is still retained.
    #[must_use]
    pub fn contains(&self, tenant: &str, sequence: u64) -> bool {
        self.entries
            .iter()
            .any(|(owner, seq)| *seq == sequence && owner.as_str() == tenant)
    }

    /// Returns the number of retained cursors.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no cursors are retained.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// State observed on a replay channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReplayConnectionState {
    /// Client is still attached; the slot remains reserved.
    Connected,
    /// Client disconnected; the reserved slot was released.
    SubscriberGone,
}

#[derive(Debug)]
struct ChannelSlots {
    active: AtomicUsize,
}

impl ChannelSlots {
    fn release(&self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

/// RAII handle for one reserved SSE replay channel.
#[derive(Debug)]
pub struct ReplayChannel {
    slots: Arc<ChannelSlots>,
    cancellation: CancellationToken,
    released: AtomicBool,
}

impl ReplayChannel {
    /// Marks the client as disconnected for the next guard observation.
    pub fn disconnect(&self) {
        self.cancellation.cancel();
    }

    /// Returns `true` when the client has requested disconnection.
    #[must_use]
    pub fn is_disconnected(&self) -> bool {
        self.cancellation.is_cancelled()
    }

    fn release(&self) {
        if !self.released.swap(true, Ordering::AcqRel) {
            self.slots.release();
        }
    }
}

impl Drop for ReplayChannel {
    fn drop(&mut self) {
        self.release();
    }
}

/// Validates replay cursors and channel leases for one tenant.
#[derive(Debug, Clone)]
pub struct SseReplayGuard {
    tenant: String,
    window: ReplayWindow,
    slots: Arc<ChannelSlots>,
}

impl SseReplayGuard {
    /// Creates a guard bound to `tenant` with a bounded replay window.
    #[must_use]
    pub fn new(tenant: impl Into<String>, capacity: NonZeroUsize) -> Self {
        Self {
            tenant: tenant.into(),
            window: ReplayWindow::new(capacity),
            slots: Arc::new(ChannelSlots {
                active: AtomicUsize::new(0),
            }),
        }
    }

    /// Records a replayable sequence for the guard's own tenant.
    pub fn record(&mut self, sequence: u64) {
        self.window.record(self.tenant.clone(), sequence);
    }

    /// Validates a cursor against the tenant scope and the replay window.
    ///
    /// # Errors
    ///
    /// Returns [`ReplayError::Malformed`] for an invalid cursor,
    /// [`ReplayError::WrongTenant`] for a foreign tenant, and
    /// [`ReplayError::OutsideWindow`] for an evicted sequence. An absent
    /// cursor starts a fresh stream and resolves to sequence zero.
    pub fn validate(&self, last_event_id: Option<&str>) -> Result<u64, ReplayError> {
        let Some(raw) = last_event_id else {
            return Ok(0);
        };
        let cursor = LastEventId::try_from(raw)?;
        if cursor.tenant() != self.tenant {
            return Err(ReplayError::WrongTenant);
        }
        if !self.window.contains(&self.tenant, cursor.sequence()) {
            return Err(ReplayError::OutsideWindow);
        }
        Ok(cursor.sequence())
    }

    /// Validates a cursor only after the channel reports an attached client.
    ///
    /// # Errors
    ///
    /// Returns [`ReplayError::SubscriberGone`] when the channel has been
    /// released, or any failure from [`Self::validate`].
    pub fn validate_with_channel(
        &self,
        last_event_id: Option<&str>,
        channel: &ReplayChannel,
    ) -> Result<u64, ReplayError> {
        if self.observe_channel(channel) == ReplayConnectionState::SubscriberGone {
            return Err(ReplayError::SubscriberGone);
        }
        self.validate(last_event_id)
    }

    /// Reserves one replay channel and returns its release handle.
    #[must_use]
    pub fn open_channel(&self) -> ReplayChannel {
        self.slots.active.fetch_add(1, Ordering::AcqRel);
        ReplayChannel {
            slots: Arc::clone(&self.slots),
            cancellation: CancellationToken::new(),
            released: AtomicBool::new(false),
        }
    }

    /// Returns the number of channel slots currently held.
    #[must_use]
    pub fn active_channels(&self) -> usize {
        self.slots.active.load(Ordering::Acquire)
    }

    /// Observes a channel and releases its slot once the client disconnects.
    #[must_use]
    pub fn observe_channel(&self, channel: &ReplayChannel) -> ReplayConnectionState {
        if channel.is_disconnected() {
            channel.release();
            ReplayConnectionState::SubscriberGone
        } else {
            ReplayConnectionState::Connected
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guarded_window() -> SseReplayGuard {
        let capacity = NonZeroUsize::new(2).expect("nonzero capacity");
        let mut guard = SseReplayGuard::new("tenant-a", capacity);
        guard.record(7);
        guard.record(8);
        guard
    }

    #[test]
    fn rejects_cursor_scoped_to_another_tenant() {
        let guard = guarded_window();
        assert_eq!(
            guard.validate(Some("tenant-b:7")),
            Err(ReplayError::WrongTenant)
        );
    }

    #[test]
    fn rejects_cursor_evicted_from_the_replay_window() {
        let mut guard = guarded_window();
        guard.record(9);
        assert_eq!(guard.window.len(), 2);
        assert_eq!(
            guard.validate(Some("tenant-a:7")),
            Err(ReplayError::OutsideWindow)
        );
        assert_eq!(guard.validate(Some("tenant-a:8")), Ok(8));
    }

    #[test]
    fn client_disconnect_releases_the_reserved_channel() {
        let guard = guarded_window();
        let channel = guard.open_channel();
        assert_eq!(guard.active_channels(), 1);
        assert_eq!(guard.observe_channel(&channel), ReplayConnectionState::Connected);
        channel.disconnect();
        assert_eq!(
            guard.observe_channel(&channel),
            ReplayConnectionState::SubscriberGone
        );
        assert_eq!(guard.active_channels(), 0);
        assert_eq!(
            guard.validate_with_channel(Some("tenant-a:8"), &channel),
            Err(ReplayError::SubscriberGone)
        );
    }

    #[test]
    fn channel_drop_releases_the_slot_once() {
        let guard = guarded_window();
        let channel = guard.open_channel();
        assert_eq!(guard.active_channels(), 1);
        drop(channel);
        assert_eq!(guard.active_channels(), 0);
    }

    #[test]
    fn malformed_cursors_are_rejected_and_absent_cursor_is_fresh() {
        let guard = guarded_window();
        assert_eq!(guard.validate(Some("tenant-a")), Err(ReplayError::Malformed));
        assert_eq!(guard.validate(Some(":7")), Err(ReplayError::Malformed));
        assert_eq!(guard.validate(Some("tenant-a:x")), Err(ReplayError::Malformed));
        assert_eq!(guard.validate(None), Ok(0));
    }
}
