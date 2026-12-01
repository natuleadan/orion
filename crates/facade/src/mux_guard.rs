//! HTTP/2 rapid-reset guard and its emitted `GOAWAY` frame.

use orion_contracts::{DomainError, ErrorKind};

/// HTTP/2 `GOAWAY` frame emitted when a reset burst trips.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GoAwayFrame {
    /// Last processed stream identifier.
    pub last_stream_id: u32,
    /// HTTP/2 error code (`0x0b` = `ENHANCE_YOUR_CALM`).
    pub error_code: u32,
}

/// Per-connection reset burst guard emitting `GOAWAY ENHANCE_YOUR_CALM`.
#[derive(Debug, Clone, Copy)]
pub struct RapidResetGuard {
    max_resets_per_window: u32,
    window_ms: u64,
    window_start_ms: u64,
    resets: u32,
}

impl Default for RapidResetGuard {
    fn default() -> Self {
        Self::new(3, 1_000)
    }
}

impl RapidResetGuard {
    /// Creates a [`RapidResetGuard`].
    pub const fn new(max_resets_per_window: u32, window_ms: u64) -> Self {
        Self {
            max_resets_per_window,
            window_ms,
            window_start_ms: 0,
            resets: 0,
        }
    }

    /// Records a reset, returning a [`GoAwayFrame`] when the burst threshold trips.
    ///
    /// # Errors
    ///
    /// Returns [`GoAwayFrame`] with `error_code = 0x0b` when exceeded.
    pub const fn record_reset_or_goaway(
        &mut self,
        now_ms: u64,
        last_stream_id: u32,
    ) -> Result<(), GoAwayFrame> {
        if now_ms.saturating_sub(self.window_start_ms) >= self.window_ms {
            self.window_start_ms = now_ms;
            self.resets = 0;
        }
        self.resets = match self.resets.checked_add(1) {
            Some(next) => next,
            None => {
                return Err(GoAwayFrame {
                    last_stream_id,
                    error_code: 0x0b,
                });
            }
        };
        if self.resets > self.max_resets_per_window {
            return Err(GoAwayFrame {
                last_stream_id,
                error_code: 0x0b,
            });
        }
        Ok(())
    }

    /// Records a reset as a [`DomainError`].
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] (`RateLimited`) when the threshold is exceeded.
    pub const fn record_reset(&mut self, now_ms: u64) -> Result<(), DomainError> {
        if self.record_reset_or_goaway(now_ms, 0).is_err() {
            return Err(DomainError::new(
                ErrorKind::RateLimited,
                "H2_RAPID_RESET",
                "excessive HTTP/2 stream resets rejected",
            ));
        }
        Ok(())
    }
}
