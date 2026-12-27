//! Transport-agnostic bidirectional session with two lanes and cooperative cancellation.
//!
//! The outbound carrier is admitted through [`BidiCarrier`], the reliable
//! `Control` lane preempts the volatile `Data` lane, and one
//! [`CancellationToken`] is shared by every peer node.

use orion_contracts::{CancellationToken, Priority};
use orion_runtime::{RuntimeError, TwoLaneQueue};

/// Admission state of the outbound carrier attached to a session.
pub trait BidiCarrier {
    /// Returns `true` while the carrier can still carry traffic at `now_ms`.
    fn can_carry(&self, now_ms: u64) -> bool;

    /// Records outbound activity at `now_ms` after a successful send.
    fn record_activity(&mut self, now_ms: u64);

    /// Suspends reconnect while the circuit breaker is open.
    ///
    /// Defaults to a no-op for carriers without a reconnect machine.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_adapters::BidiCarrier;
    ///
    /// struct Stub;
    /// impl BidiCarrier for Stub {
    ///     fn can_carry(&self, _now_ms: u64) -> bool { true }
    ///     fn record_activity(&mut self, _now_ms: u64) {}
    /// }
    /// let mut carrier = Stub;
    /// carrier.note_reconnect_breaker();
    /// assert!(!carrier.reconnect_is_stale(0));
    /// ```
    fn note_reconnect_breaker(&mut self) {}

    /// Resumes reconnect after the circuit breaker closes.
    ///
    /// Defaults to a no-op for carriers without a reconnect machine.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_adapters::BidiCarrier;
    ///
    /// struct Stub;
    /// impl BidiCarrier for Stub {
    ///     fn can_carry(&self, _now_ms: u64) -> bool { true }
    ///     fn record_activity(&mut self, _now_ms: u64) {}
    /// }
    /// let mut carrier = Stub;
    /// carrier.reset_reconnect();
    /// ```
    fn reset_reconnect(&mut self) {}

    /// Returns `true` when the carrier's reconnect heartbeat is stale.
    ///
    /// Defaults to `false` for carriers without reconnect liveness.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_adapters::BidiCarrier;
    ///
    /// struct Stub;
    /// impl BidiCarrier for Stub {
    ///     fn can_carry(&self, _now_ms: u64) -> bool { true }
    ///     fn record_activity(&mut self, _now_ms: u64) {}
    /// }
    /// assert!(!Stub.reconnect_is_stale(0));
    /// ```
    fn reconnect_is_stale(&self, _now_ms: u64) -> bool {
        false
    }
}

#[cfg(feature = "wss")]
impl BidiCarrier for orion_transport_wss::WssClient {
    fn can_carry(&self, now_ms: u64) -> bool {
        self.has_reconnect_budget() && !self.reconnect_is_stale(now_ms)
    }

    fn record_activity(&mut self, now_ms: u64) {
        self.note_heartbeat(now_ms);
    }

    fn note_reconnect_breaker(&mut self) {
        self.note_breaker_open();
    }

    fn reset_reconnect(&mut self) {
        orion_transport_wss::WssClient::reset_reconnect(self);
    }

    fn reconnect_is_stale(&self, now_ms: u64) -> bool {
        self.is_reconnect_stale(now_ms)
    }
}

#[cfg(feature = "grpc")]
impl BidiCarrier for orion_transport_grpc::GrpcClient {
    fn can_carry(&self, now_ms: u64) -> bool {
        !self.is_idle_expired(now_ms)
    }

    fn record_activity(&mut self, now_ms: u64) {
        self.touch(now_ms);
    }
}

/// Bidirectional session keeping `Control` ahead of `Data` across peer nodes.
#[derive(Debug)]
pub struct BidiSession<T, C> {
    queue: TwoLaneQueue<T>,
    cancellation: CancellationToken,
    carrier: C,
}

impl<T, C: BidiCarrier> BidiSession<T, C> {
    /// Creates a session with a fresh cancellation token.
    #[must_use]
    pub fn new(capacity: usize, carrier: C) -> Self {
        Self::with_cancellation(capacity, carrier, CancellationToken::new())
    }

    /// Creates a session sharing `cancellation` with peer nodes.
    #[must_use]
    pub const fn with_cancellation(
        capacity: usize,
        carrier: C,
        cancellation: CancellationToken,
    ) -> Self {
        Self {
            queue: TwoLaneQueue::new(capacity),
            cancellation,
            carrier,
        }
    }

    /// Returns the token shared with every peer node.
    #[must_use]
    pub fn cancellation(&self) -> CancellationToken {
        self.cancellation.clone()
    }

    /// Returns the attached outbound carrier.
    #[must_use]
    pub const fn carrier(&self) -> &C {
        &self.carrier
    }

    /// Returns the attached outbound carrier for mutable policy updates.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_adapters::{BidiCarrier, BidiSession};
    ///
    /// struct Stub;
    /// impl BidiCarrier for Stub {
    ///     fn can_carry(&self, _now_ms: u64) -> bool { true }
    ///     fn record_activity(&mut self, _now_ms: u64) {}
    /// }
    /// let mut session = BidiSession::<u8, Stub>::new(2, Stub);
    /// session.carrier_mut().note_reconnect_breaker();
    /// ```
    #[must_use]
    pub fn carrier_mut(&mut self) -> &mut C {
        &mut self.carrier
    }

    /// Returns `true` once any peer requested cancellation.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancellation.is_cancelled()
    }

    /// Requests cancellation observable by every peer sharing the token.
    pub fn cancel(&self) {
        self.cancellation.cancel();
    }

    /// Reports whether the carrier can still carry traffic at `now_ms`.
    #[must_use]
    pub fn can_carry(&self, now_ms: u64) -> bool {
        self.carrier.can_carry(now_ms)
    }

    /// Enqueues `item` on the reliable `Control` lane.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::ShutdownTriggered`] when the session is cancelled
    /// or the carrier is exhausted, and [`RuntimeError::QueueFull`] at capacity.
    pub fn send_control(&mut self, item: T, now_ms: u64) -> Result<(), RuntimeError> {
        self.send(Priority::Control, item, now_ms)
    }

    /// Enqueues `item` on the volatile `Data` lane.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::ShutdownTriggered`] when the session is cancelled
    /// or the carrier is exhausted, and [`RuntimeError::QueueFull`] at capacity.
    pub fn send_data(&mut self, item: T, now_ms: u64) -> Result<(), RuntimeError> {
        self.send(Priority::Bulk, item, now_ms)
    }

    /// Enqueues a decoded inbound frame on the chosen lane.
    ///
    /// Wire adapters decode frames before calling this seam; the carrier is
    /// recorded exactly as on an outbound send.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::ShutdownTriggered`] when cancelled, or
    /// [`RuntimeError::QueueFull`] at capacity.
    pub fn ingest_frame(
        &mut self,
        item: T,
        priority: Priority,
        now_ms: u64,
    ) -> Result<(), RuntimeError> {
        if self.is_cancelled() || !self.carrier.can_carry(now_ms) {
            return Err(RuntimeError::ShutdownTriggered);
        }
        self.queue.push(priority, item)?;
        self.carrier.record_activity(now_ms);
        Ok(())
    }

    /// Applies a decoded peer close frame to this session's own token.
    pub fn ingest_close(&self) {
        self.cancel();
    }

    /// Pops the highest-priority item unless cancellation was requested.
    #[must_use]
    pub fn recv(&mut self) -> Option<T> {
        if self.is_cancelled() {
            return None;
        }
        self.queue.pop()
    }

    /// Drains all queued items in priority order, stopping at cancellation.
    #[must_use]
    pub fn drain(&mut self) -> Vec<T> {
        let mut items = Vec::new();
        while let Some(item) = self.recv() {
            items.push(item);
        }
        items
    }

    fn send(&mut self, priority: Priority, item: T, now_ms: u64) -> Result<(), RuntimeError> {
        if self.is_cancelled() || !self.carrier.can_carry(now_ms) {
            return Err(RuntimeError::ShutdownTriggered);
        }
        self.queue.push(priority, item)?;
        self.carrier.record_activity(now_ms);
        Ok(())
    }
}
