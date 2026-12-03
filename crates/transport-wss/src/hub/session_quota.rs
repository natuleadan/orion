//! Per-session frame and byte quotas for [`RoomHub`].
//!
//! The socket read loop belongs to the host (Sans-IO boundary); this seam is
//! where the host charges each inbound frame before decoding or broadcasting.

use orion_resilience::{RateLimitDimension, ResilienceError};

use super::RoomHub;

impl RoomHub {
    /// Charges one inbound frame against the bound session's quotas.
    ///
    /// The frame count uses a configurable time window and the byte count uses
    /// a one-second bandwidth window. An unbound client is rejected.
    ///
    /// # Examples
    ///
    /// ```
    /// use orion_transport_wss::RoomHub;
    ///
    /// let mut hub = RoomHub::new().with_session_frame_quota(2, 1_000, 4_096);
    /// hub.bind_session("c1", "u1", 0);
    /// assert!(hub.admit_client_frame("c1", 8, 0).is_ok());
    /// assert!(hub.admit_client_frame("unknown", 8, 0).is_err());
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`ResilienceError::RateLimited`] when the frame window is
    /// exhausted or the client is not bound, and
    /// [`ResilienceError::BandwidthExceeded`] when the byte budget is exceeded.
    pub fn admit_client_frame(
        &mut self,
        client_id: &str,
        byte_len: u64,
        now_ms: u64,
    ) -> Result<(), ResilienceError> {
        let Some(session) = self.sessions.get_mut(client_id) else {
            return Err(ResilienceError::RateLimited);
        };
        let key = RateLimitDimension::Identity.scoped_key(client_id);
        session.frame_limiter.check_and_consume(&key, now_ms)?;
        session.byte_quota.try_consume(byte_len, now_ms)
    }
}
