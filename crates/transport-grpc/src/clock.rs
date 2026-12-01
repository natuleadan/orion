//! Host monotonic clock port for gRPC deadline evaluation.

use std::time::{SystemTime, UNIX_EPOCH};

use orion_contracts::MonotonicClockPort;

/// Production monotonic milliseconds clock backed by the host clock.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemMonotonicClock;

impl MonotonicClockPort for SystemMonotonicClock {
    fn now_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
    }
}
