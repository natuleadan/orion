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
    fn normalized(self) -> Self {
        match self {
            Self::Enabled(0) => Self::Disabled,
            other => other,
        }
    }

    pub(crate) fn interval_ms(self) -> Option<u64> {
        match self.normalized() {
            Self::Enabled(ms) => Some(ms),
            Self::Disabled => None,
        }
    }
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
        }
    }
}

impl SseHubConfig {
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
    pub(crate) heartbeat: HeartbeatPolicy,
    pub(crate) retry_ms: Option<u64>,
    pub(crate) _lease: SseChannelLease,
}

/// Rejection emitted when opening a live SSE channel fails before streaming starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SseSubscribeRejection {
    pub(crate) status: u16,
    pub(crate) error: DomainError,
}

struct ChannelState {
    tenant: String,
    next_seq: u64,
    guard: SseReplayGuard,
    retained: VecDeque<(u64, String)>,
    retained_cap: usize,
    subscribers: Vec<mpsc::Sender<String>>,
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
        ch.subscribers.retain(|tx| match tx.try_send(frame.clone()) {
            Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => true,
            Err(mpsc::error::TrySendError::Closed(_)) => false,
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
        ch.subscribers.push(tx);
        Ok(SseSubscription {
            replay_frames,
            receiver: rx,
            heartbeat: self.config.heartbeat.normalized(),
            retry_ms: self.config.retry_ms,
            _lease: lease,
        })
    }
}

#[cfg(test)]
mod heartbeat_tests {
    use super::{HeartbeatPolicy, SseHub, SseHubConfig};

    #[test]
    fn heartbeat_policy_mapping_and_normalization() {
        assert_eq!(SseHubConfig::default().heartbeat, HeartbeatPolicy::Enabled(23_000));
        assert_eq!(SseHubConfig::default().keepalive_ms, 23_000);
        let disabled = SseHubConfig::default().with_keepalive_ms(0);
        assert_eq!(disabled.heartbeat, HeartbeatPolicy::Disabled, "zero interval disables instead of busy-looping");
        let zero = SseHubConfig::default().with_heartbeat_policy(HeartbeatPolicy::Enabled(0));
        assert_eq!(zero.heartbeat, HeartbeatPolicy::Disabled);
        assert_eq!(zero.keepalive_ms, 0);
        let short = SseHubConfig::default().with_heartbeat_policy(HeartbeatPolicy::Enabled(10));
        assert_eq!(short.keepalive_ms, 10);
        let legacy = SseHubConfig::default().with_keepalive_ms(250);
        assert_eq!(legacy.heartbeat, HeartbeatPolicy::Enabled(250));
    }

    #[test]
    fn subscription_carries_heartbeat_and_retry_policy() {
        let hub = SseHub::new(
            SseHubConfig::default()
                .with_heartbeat_policy(HeartbeatPolicy::Disabled)
                .with_retry_ms(1_500),
        );
        hub.register_channel("/events/orders", "tenant-a");
        let subscription = hub
            .subscribe("/events/orders", None)
            .expect("subscribe");
        assert_eq!(subscription.heartbeat, HeartbeatPolicy::Disabled);
        assert_eq!(subscription.retry_ms, Some(1_500));
    }
}
