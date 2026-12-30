//! Live Server-Sent Events hub with bounded replay (`Last-Event-ID`) and channel caps.

use std::collections::{BTreeMap, VecDeque};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use orion_contracts::{DomainError, ErrorKind};
use orion_transport_rest::sse::{ReplayError, ReplayWindow, SseEvent, SseReplayGuard};
use tokio::sync::mpsc;

/// Idle keep-alive policy for SSE streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HeartbeatPolicy {
    /// Emit `: ping` comment frames every interval milliseconds.
    /// `Enabled(0)` is normalized to [`HeartbeatPolicy::Disabled`] by
    /// the setters (never a busy loop).
    Enabled(u64),
    /// Never emit keep-alive frames.
    Disabled,
}

impl HeartbeatPolicy {
    const fn normalized(self) -> Self {
        match self {
            Self::Enabled(0) => Self::Disabled,
            other => other,
        }
    }

    pub(crate) const fn interval_ms(self) -> Option<u64> {
        match self.normalized() {
            Self::Enabled(ms) => Some(ms),
            Self::Disabled => None,
        }
    }
}

/// Policy applied when an SSE subscriber exceeds its queue or byte budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum SlowSubscriberPolicy {
    /// Drop the newest event for that slow subscriber while keeping its stream open.
    #[default]
    DropNewest,
    /// Disconnect the slow subscriber cleanly by closing its channel sender.
    Disconnect,
}

/// Configuration for [`SseHub`] replay retention, channel cap and keep-alive cadence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SseHubConfig {
    /// Maximum concurrent open SSE stream subscriptions across all registered channels.
    pub max_channels: usize,
    /// Maximum number of recent events retained per channel for `Last-Event-ID` replay.
    pub replay_capacity: usize,
    /// Interval in milliseconds between idle `: ping` keep-alive frames.
    /// Kept in sync with `heartbeat`; prefer `with_heartbeat_policy`.
    pub keepalive_ms: u64,
    /// Idle keep-alive policy (default `Enabled(23_000)`).
    pub heartbeat: HeartbeatPolicy,
    /// Initial `retry:` reconnection delay in milliseconds, when set.
    pub retry_ms: Option<u64>,
    /// Bounded subscriber inbox capacity per active stream.
    pub subscriber_buffer: usize,
    /// Optional per-subscriber pending byte budget (`None` disables byte capping).
    pub max_pending_bytes: Option<usize>,
    /// Policy when a subscriber hits `subscriber_buffer` or `max_pending_bytes`.
    pub slow_subscriber_policy: SlowSubscriberPolicy,
    /// Optional maximum lifetime for any single SSE stream in milliseconds (`None` = unbounded).
    pub max_stream_duration_ms: Option<u64>,
}

impl Default for SseHubConfig {
    fn default() -> Self {
        Self {
            max_channels: 128,
            replay_capacity: 64,
            keepalive_ms: 23_000,
            heartbeat: HeartbeatPolicy::Enabled(23_000),
            retry_ms: None,
            subscriber_buffer: 64,
            max_pending_bytes: None,
            slow_subscriber_policy: SlowSubscriberPolicy::DropNewest,
            max_stream_duration_ms: None,
        }
    }
}

impl SseHubConfig {
    /// Sets an opt-in maximum lifetime per SSE stream (`0` disables the cap).
    #[must_use]
    pub const fn with_max_stream_duration_ms(mut self, ms: u64) -> Self {
        self.max_stream_duration_ms = if ms == 0 { None } else { Some(ms) };
        self
    }

    /// Validates that server keep-alive cadence is strictly below the client `stale_timeout_ms`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`InvalidInput`) if heartbeat is disabled (`0`) or `>= stale_timeout_ms`.
    pub const fn validate_against_stale_timeout(
        &self,
        stale_timeout_ms: u64,
    ) -> Result<(), DomainError> {
        let Some(interval) = self.heartbeat.interval_ms() else {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "SSE_KEEPALIVE_CONTRACT_INVALID",
                "sse keepalive must be enabled and strictly less than stale_timeout_ms",
            ));
        };
        if interval >= stale_timeout_ms {
            return Err(DomainError::new(
                ErrorKind::InvalidInput,
                "SSE_KEEPALIVE_CONTRACT_INVALID",
                "sse keepalive_ms must be strictly less than stale_timeout_ms",
            ));
        }
        Ok(())
    }
    /// Sets the maximum concurrent live SSE subscriptions.
    #[must_use]
    pub const fn with_max_channels(mut self, max_channels: usize) -> Self {
        self.max_channels = max_channels;
        self
    }

    /// Sets the per-channel `Last-Event-ID` replay retention window size.
    #[must_use]
    pub const fn with_replay_capacity(mut self, replay_capacity: usize) -> Self {
        self.replay_capacity = replay_capacity;
        self
    }

    /// Sets the idle keep-alive `: ping` interval in milliseconds.
    /// `0` disables heartbeats (normalized to `Disabled`).
    #[must_use]
    pub fn with_keepalive_ms(mut self, keepalive_ms: u64) -> Self {
        self.keepalive_ms = keepalive_ms;
        self.heartbeat = HeartbeatPolicy::Enabled(keepalive_ms).normalized();
        self
    }

    /// Sets the idle keep-alive policy. `Enabled(0)` means disabled.
    #[must_use]
    pub fn with_heartbeat_policy(mut self, policy: HeartbeatPolicy) -> Self {
        self.heartbeat = policy.normalized();
        self.keepalive_ms = self.heartbeat.interval_ms().unwrap_or(0);
        self
    }

    /// Sets the initial `retry:` reconnection delay frame (milliseconds).
    #[must_use]
    pub const fn with_retry_ms(mut self, retry_ms: u64) -> Self {
        self.retry_ms = Some(retry_ms);
        self
    }

    /// Sets the bounded per-subscriber frame channel size.
    #[must_use]
    pub const fn with_subscriber_buffer(mut self, subscriber_buffer: usize) -> Self {
        self.subscriber_buffer = subscriber_buffer;
        self
    }

    /// Sets an opt-in per-subscriber pending byte budget (`max_pending_bytes`).
    #[must_use]
    pub const fn with_max_pending_bytes(mut self, max_pending_bytes: usize) -> Self {
        self.max_pending_bytes = Some(max_pending_bytes);
        self
    }

    /// Selects the slow-subscriber overflow policy (`DropNewest` or `Disconnect`).
    #[must_use]
    pub const fn with_slow_subscriber_policy(mut self, policy: SlowSubscriberPolicy) -> Self {
        self.slow_subscriber_policy = policy;
        self
    }
}

/// RAII lease releasing an active SSE channel slot when the stream finishes or drops.
pub(crate) struct SseChannelLease {
    active: Arc<AtomicUsize>,
}

impl Drop for SseChannelLease {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Active subscription stream returned by [`SseHub::subscribe`].
pub(crate) struct SseSubscription {
    pub(crate) replay_frames: Vec<String>,
    pub(crate) receiver: mpsc::Receiver<String>,
    pending_bytes: Arc<AtomicUsize>,
    pub(crate) heartbeat: HeartbeatPolicy,
    pub(crate) retry_ms: Option<u64>,
    pub(crate) max_stream_duration_ms: Option<u64>,
    pub(crate) stream_cancel: orion_contracts::CancellationToken,
    pub(crate) _lease: SseChannelLease,
}

impl SseSubscription {
    /// Pops the next live frame and releases its pending byte budget.
    pub(crate) async fn recv_frame(&mut self) -> Option<String> {
        let frame = self.receiver.recv().await?;
        self.pending_bytes.fetch_sub(frame.len(), Ordering::AcqRel);
        Some(frame)
    }
}

/// Rejection emitted when opening a live SSE channel fails before streaming starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SseSubscribeRejection {
    pub(crate) status: u16,
    pub(crate) error: DomainError,
}

struct SubscriberSlot {
    tx: mpsc::Sender<String>,
    pending_bytes: Arc<AtomicUsize>,
}

impl SubscriberSlot {
    fn try_reserve_bytes(&self, bytes: usize, cap: Option<usize>) -> bool {
        let Some(limit) = cap else {
            self.pending_bytes.fetch_add(bytes, Ordering::AcqRel);
            return true;
        };
        let mut current = self.pending_bytes.load(Ordering::Acquire);
        loop {
            let Some(next) = current.checked_add(bytes) else {
                return false;
            };
            if next > limit {
                return false;
            }
            match self.pending_bytes.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(observed) => current = observed,
            }
        }
    }
}

struct ChannelState {
    tenant: String,
    next_seq: u64,
    guard: SseReplayGuard,
    retained: VecDeque<(u64, String)>,
    retained_cap: usize,
    subscribers: Vec<SubscriberSlot>,
}

/// Thread-safe SSE channel hub shared between HTTP serving and producer tasks.
#[derive(Clone)]
pub struct SseHub {
    config: SseHubConfig,
    channels: Arc<Mutex<BTreeMap<String, ChannelState>>>,
    active_channels: Arc<AtomicUsize>,
}

impl std::fmt::Debug for SseHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SseHub")
            .field("config", &self.config)
            .field("active_channels", &self.active_channels.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl Default for SseHub {
    fn default() -> Self {
        Self::new(SseHubConfig::default())
    }
}

impl SseHub {
    /// Creates an SSE hub with explicit capacity, replay, and keep-alive bounds.
    #[must_use]
    pub fn new(config: SseHubConfig) -> Self {
        Self {
            config,
            channels: Arc::new(Mutex::new(BTreeMap::new())),
            active_channels: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Registers a named SSE path owned by `tenant` so `GET <path>` opens a live stream.
    pub fn register_channel(&self, path: impl Into<String>, tenant: impl Into<String>) {
        let tenant_str = tenant.into();
        let cap = NonZeroUsize::new(self.config.replay_capacity.max(1)).unwrap_or(NonZeroUsize::MIN);
        let _ = ReplayWindow::new(cap);
        if let Ok(mut guard) = self.channels.lock() {
            guard.insert(
                path.into(),
                ChannelState {
                    guard: SseReplayGuard::new(tenant_str.clone(), cap),
                    tenant: tenant_str,
                    next_seq: 0,
                    retained: VecDeque::new(),
                    retained_cap: cap.get(),
                    subscribers: Vec::new(),
                },
            );
        }
    }

    /// Returns `true` when `path` matches a registered live SSE channel.
    #[must_use]
    pub fn has_channel(&self, path: &str) -> bool {
        self.channels
            .lock()
            .is_ok_and(|guard| guard.contains_key(path))
    }

    /// Returns the number of currently active live SSE streams across all channels.
    #[must_use]
    pub fn active_channels(&self) -> usize {
        self.active_channels.load(Ordering::Acquire)
    }

    /// Publishes an event onto `path` asynchronously relative to HTTP handlers.
    ///
    /// Assigns a monotonic `<tenant>:<seq>` identifier, retains it in the replay
    /// window, and pushes the encoded SSE frame to every connected subscriber.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`NotFound`) when `path` is not a registered channel.
    pub fn publish(&self, path: &str, event: SseEvent) -> Result<u64, DomainError> {
        let mut channels = self.channels.lock().map_err(|_poison| {
            DomainError::new(ErrorKind::Unavailable, "SSE_HUB_LOCK", "sse hub lock poisoned")
        })?;
        let Some(ch) = channels.get_mut(path) else {
            return Err(DomainError::new(
                ErrorKind::NotFound,
                "SSE_CHANNEL_NOT_FOUND",
                "sse channel not registered",
            ));
        };
        ch.next_seq = ch.next_seq.saturating_add(1);
        let seq = ch.next_seq;
        let id = format!("{}:{seq}", ch.tenant);
        let frame = event.with_id(id).encode();
        ch.guard.record(seq);
        if ch.retained.len() >= ch.retained_cap {
            let _ = ch.retained.pop_front();
        }
        ch.retained.push_back((seq, frame.clone()));
        let byte_cap = self.config.max_pending_bytes;
        let slow_policy = self.config.slow_subscriber_policy;
        let frame_len = frame.len();
        ch.subscribers.retain(|slot| {
            if !slot.try_reserve_bytes(frame_len, byte_cap) {
                return slow_policy == SlowSubscriberPolicy::DropNewest;
            }
            match slot.tx.try_send(frame.clone()) {
                Ok(()) => true,
                Err(mpsc::error::TrySendError::Full(_)) => {
                    slot.pending_bytes.fetch_sub(frame_len, Ordering::AcqRel);
                    slow_policy == SlowSubscriberPolicy::DropNewest
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    slot.pending_bytes.fetch_sub(frame_len, Ordering::AcqRel);
                    false
                }
            }
        });
        Ok(seq)
    }

    /// Subscribes a live client to `path`, enforcing channel limits and `Last-Event-ID`.
    pub(crate) fn subscribe(
        &self,
        path: &str,
        last_event_id: Option<&str>,
    ) -> Result<SseSubscription, SseSubscribeRejection> {
        let mut channels = self.channels.lock().map_err(|_poison| SseSubscribeRejection {
            status: 503,
            error: DomainError::new(ErrorKind::Unavailable, "SSE_HUB_LOCK", "sse hub lock poisoned"),
        })?;
        let Some(ch) = channels.get_mut(path) else {
            return Err(SseSubscribeRejection {
                status: 404,
                error: DomainError::new(
                    ErrorKind::NotFound,
                    "SSE_CHANNEL_NOT_FOUND",
                    "sse channel not registered",
                ),
            });
        };
        let last_seq = ch.guard.validate(last_event_id).map_err(|err| match err {
            ReplayError::OutsideWindow => SseSubscribeRejection {
                status: 410,
                error: DomainError::new(
                    ErrorKind::NotFound,
                    "SSE_REPLAY_OUTSIDE_WINDOW",
                    "last-event-id is outside the retained replay window",
                ),
            },
            ReplayError::Malformed | ReplayError::WrongTenant | ReplayError::SubscriberGone => {
                SseSubscribeRejection {
                    status: 400,
                    error: DomainError::new(
                        ErrorKind::InvalidInput,
                        "SSE_REPLAY_INVALID",
                        "invalid or cross-tenant last-event-id",
                    ),
                }
            }
            _ => SseSubscribeRejection {
                status: 400,
                error: DomainError::new(
                    ErrorKind::InvalidInput,
                    "SSE_REPLAY_INVALID",
                    "invalid last-event-id",
                ),
            },
        })?;

        loop {
            let current = self.active_channels.load(Ordering::Acquire);
            if current >= self.config.max_channels {
                return Err(SseSubscribeRejection {
                    status: 503,
                    error: DomainError::new(
                        ErrorKind::Unavailable,
                        "SSE_CHANNEL_LIMIT",
                        "maximum concurrent sse channels reached",
                    ),
                });
            }
            if self
                .active_channels
                .compare_exchange(current, current + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                break;
            }
        }
        let lease = SseChannelLease {
            active: Arc::clone(&self.active_channels),
        };
        let replay_frames = if last_event_id.is_some() {
            ch.retained
                .iter()
                .filter(|(seq, _)| *seq > last_seq)
                .map(|(_, frame)| frame.clone())
                .collect()
        } else {
            Vec::new()
        };
        let (tx, rx) = mpsc::channel(self.config.subscriber_buffer.max(1));
        let pending_bytes = Arc::new(AtomicUsize::new(0));
        ch.subscribers.push(SubscriberSlot { tx, pending_bytes: Arc::clone(&pending_bytes) });
        Ok(SseSubscription {
            replay_frames,
            receiver: rx,
            pending_bytes,
            heartbeat: self.config.heartbeat.normalized(),
            retry_ms: self.config.retry_ms,
            max_stream_duration_ms: self.config.max_stream_duration_ms,
            stream_cancel: orion_contracts::CancellationToken::new(),
            _lease: lease,
        })
    }
}

#[cfg(test)]
#[path = "sse_hub_tests.rs"]
mod heartbeat_tests;
